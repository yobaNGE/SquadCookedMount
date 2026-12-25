#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    bool ParseDiagnosticZenHeader(
        const TArray<uint8>& Bytes,
        FDiagnosticZenHeaderView& OutHeader,
        FString& OutError)
    {
        OutError.Reset();
        OutHeader = FDiagnosticZenHeaderView();

        if (Bytes.Num() < static_cast<int32>(sizeof(FZenPackageSummary)))
        {
            OutError = TEXT("package data is smaller than FZenPackageSummary");
            return false;
        }

        const uint8* Data = Bytes.GetData();
        const FZenPackageSummary* Summary =
            reinterpret_cast<const FZenPackageSummary*>(Data);

        if (Summary->HeaderSize < sizeof(FZenPackageSummary) ||
            Summary->HeaderSize > static_cast<uint32>(Bytes.Num()))
        {
            OutError = FString::Printf(
                TEXT("invalid HeaderSize=%u packageBytes=%d"),
                Summary->HeaderSize,
                Bytes.Num());
            return false;
        }

        TArrayView<const uint8> HeaderData(
            Data + sizeof(FZenPackageSummary),
            Summary->HeaderSize - sizeof(FZenPackageSummary));
        FMemoryReaderView Reader(HeaderData);

        FZenPackageVersioningInfo VersioningInfo{};
        const FZenPackageVersioningInfo* LocalVersioning = nullptr;
        if (Summary->bHasVersioningInfo)
        {
            Reader << VersioningInfo;
            LocalVersioning = &VersioningInfo;
        }

        OutHeader.bHasDependencyBundles =
            LocalVersioning == nullptr ||
            LocalVersioning->ZenVersion >= EZenPackageVersion::ExportDependencies;

        FZenPackageCellOffsets CellOffsets;
        if (LocalVersioning == nullptr ||
            LocalVersioning->PackageVersion >= EUnrealEngineObjectUE5Version::VERSE_CELLS)
        {
            Reader << CellOffsets.CellImportMapOffset;
            Reader << CellOffsets.CellExportMapOffset;
        }
        else
        {
            CellOffsets.CellImportMapOffset = Summary->ExportBundleEntriesOffset;
            CellOffsets.CellExportMapOffset = Summary->ExportBundleEntriesOffset;
        }

        OutHeader.NameMap.Load(Reader, FMappedName::EType::Package);
        if (Reader.IsError() || Reader.IsCriticalError())
        {
            OutError = TEXT("failed while reading Zen package name map");
            return false;
        }
        OutHeader.PackageName = OutHeader.NameMap.GetName(Summary->Name);

        auto OffsetInHeader = [Summary](int32 Offset)
        {
            return Offset >= 0 && static_cast<uint32>(Offset) <= Summary->HeaderSize;
        };

        if (!OffsetInHeader(Summary->ImportedPublicExportHashesOffset) ||
            !OffsetInHeader(Summary->ImportMapOffset) ||
            !OffsetInHeader(Summary->ExportMapOffset) ||
            !OffsetInHeader(CellOffsets.CellImportMapOffset) ||
            !OffsetInHeader(Summary->ImportedPackageNamesOffset) ||
            Summary->ImportedPublicExportHashesOffset > Summary->ImportMapOffset ||
            Summary->ImportMapOffset > Summary->ExportMapOffset ||
            Summary->ExportMapOffset > CellOffsets.CellImportMapOffset)
        {
            OutError = TEXT("invalid or non-monotonic Zen header offsets");
            return false;
        }

        // Dependency bundles are optional for the UFunction ScriptImport bridge.
        // If their layout cannot be proven, leave ImportMap dependencies intact
        // and fail closed for ImportMap conversion; direct SuperIndex conversion
        // can still proceed because it does not need local dependency pruning.
        if (OutHeader.bHasDependencyBundles &&
            (!OffsetInHeader(CellOffsets.CellExportMapOffset) ||
             !OffsetInHeader(Summary->ExportBundleEntriesOffset) ||
             !OffsetInHeader(Summary->DependencyBundleHeadersOffset) ||
             !OffsetInHeader(Summary->DependencyBundleEntriesOffset) ||
             CellOffsets.CellImportMapOffset > CellOffsets.CellExportMapOffset ||
             CellOffsets.CellExportMapOffset > Summary->ExportBundleEntriesOffset ||
             Summary->ExportBundleEntriesOffset > Summary->DependencyBundleHeadersOffset ||
             Summary->DependencyBundleHeadersOffset > Summary->DependencyBundleEntriesOffset ||
             Summary->DependencyBundleEntriesOffset > Summary->ImportedPackageNamesOffset))
        {
            OutHeader.bHasDependencyBundles = false;
        }

        const int32 HashBytes =
            Summary->ImportMapOffset - Summary->ImportedPublicExportHashesOffset;
        const int32 ImportBytes =
            Summary->ExportMapOffset - Summary->ImportMapOffset;
        const int32 ExportBytes =
            CellOffsets.CellImportMapOffset - Summary->ExportMapOffset;
        int32 CellExportBytes =
            OutHeader.bHasDependencyBundles
                ? Summary->ExportBundleEntriesOffset -
                    CellOffsets.CellExportMapOffset
                : 0;
        int32 DependencyHeaderBytes =
            OutHeader.bHasDependencyBundles
                ? Summary->DependencyBundleEntriesOffset -
                    Summary->DependencyBundleHeadersOffset
                : 0;
        int32 DependencyEntryBytes =
            OutHeader.bHasDependencyBundles
                ? Summary->ImportedPackageNamesOffset -
                    Summary->DependencyBundleEntriesOffset
                : 0;

        if ((HashBytes % sizeof(uint64)) != 0 ||
            (ImportBytes % sizeof(FPackageObjectIndex)) != 0 ||
            (ExportBytes % sizeof(FExportMapEntry)) != 0)
        {
            OutError = TEXT("Zen header core array offsets are not element-aligned");
            return false;
        }
        if (OutHeader.bHasDependencyBundles &&
            ((CellExportBytes % sizeof(FCellExportMapEntry)) != 0 ||
             (DependencyHeaderBytes % sizeof(FDependencyBundleHeader)) != 0 ||
             (DependencyEntryBytes % sizeof(FDependencyBundleEntry)) != 0))
        {
            OutHeader.bHasDependencyBundles = false;
            CellExportBytes = 0;
            DependencyHeaderBytes = 0;
            DependencyEntryBytes = 0;
        }
        if (OutHeader.bHasDependencyBundles)
        {
            OutHeader.CellExportCount =
                CellExportBytes / sizeof(FCellExportMapEntry);
        }

        OutHeader.ImportedPublicExportHashes = TArrayView<const uint64>(
            reinterpret_cast<const uint64*>(
                Data + Summary->ImportedPublicExportHashesOffset),
            HashBytes / sizeof(uint64));
        OutHeader.ImportMap = TArrayView<const FPackageObjectIndex>(
            reinterpret_cast<const FPackageObjectIndex*>(
                Data + Summary->ImportMapOffset),
            ImportBytes / sizeof(FPackageObjectIndex));
        OutHeader.ExportMap = TArrayView<const FExportMapEntry>(
            reinterpret_cast<const FExportMapEntry*>(
                Data + Summary->ExportMapOffset),
            ExportBytes / sizeof(FExportMapEntry));
        if (OutHeader.bHasDependencyBundles)
        {
            OutHeader.DependencyBundleHeaders =
                TArrayView<const FDependencyBundleHeader>(
                    reinterpret_cast<const FDependencyBundleHeader*>(
                        Data + Summary->DependencyBundleHeadersOffset),
                    DependencyHeaderBytes / sizeof(FDependencyBundleHeader));
            OutHeader.DependencyBundleEntries =
                TArrayView<const FDependencyBundleEntry>(
                    reinterpret_cast<const FDependencyBundleEntry*>(
                        Data + Summary->DependencyBundleEntriesOffset),
                    DependencyEntryBytes / sizeof(FDependencyBundleEntry));
        }

#if WITH_EDITOR
        if (Summary->ImportedPackageNamesOffset < static_cast<int32>(Summary->HeaderSize))
        {
            TArrayView<const uint8> ImportedNamesData(
                Data + Summary->ImportedPackageNamesOffset,
                Summary->HeaderSize - Summary->ImportedPackageNamesOffset);
            FMemoryReaderView ImportedNamesReader(ImportedNamesData);
            FZenPackageImportedPackageNamesContainer Container;
            ImportedNamesReader << Container;
            if (!ImportedNamesReader.IsError() &&
                !ImportedNamesReader.IsCriticalError())
            {
                OutHeader.ImportedPackageNames = MoveTemp(Container.Names);
            }
        }
#endif

        return true;
    }

    bool ReadDiagnosticPackageData(
        const TArray<FString>& PakPaths,
        FPackageId PackageId,
        TArray<uint8>& OutBytes,
        FString& OutSourceUtoc,
        FString& OutError)
    {
        OutBytes.Reset();
        OutSourceUtoc.Reset();
        OutError.Reset();

        TSet<FString> VisitedUtocs;
        const FIoChunkId ChunkId = CreatePackageDataChunkId(PackageId);

        for (const FString& PakPath : PakPaths)
        {
            const FString UtocPath = NormalizeFilename(
                FPaths::ChangeExtension(PakPath, TEXT("utoc")));
            FString Key = UtocPath;
            Key.ToLowerInline();
            if (VisitedUtocs.Contains(Key) ||
                !IFileManager::Get().FileExists(*UtocPath))
            {
                continue;
            }
            VisitedUtocs.Add(Key);

            FIoStoreReader Reader;
            TMap<FGuid, FAES::FAESKey> DecryptionKeys;
            const FIoStatus InitStatus = Reader.Initialize(
                RemoveUtocExtension(UtocPath),
                DecryptionKeys);
            if (!InitStatus.IsOk())
            {
                continue;
            }

            if (!Reader.GetChunkInfo(ChunkId).IsOk())
            {
                continue;
            }

            TIoStatusOr<FIoBuffer> ReadResult =
                Reader.Read(ChunkId, FIoReadOptions());
            if (!ReadResult.IsOk())
            {
                OutError = ReadResult.Status().ToString();
                continue;
            }

            FIoBuffer Buffer = ReadResult.ConsumeValueOrDie();
            if (Buffer.DataSize() == 0 ||
                Buffer.DataSize() > static_cast<uint64>(MAX_int32))
            {
                OutError = TEXT("package data chunk has invalid size");
                return false;
            }

            OutBytes.SetNumUninitialized(static_cast<int32>(Buffer.DataSize()));
            FMemory::Memcpy(OutBytes.GetData(), Buffer.Data(), Buffer.DataSize());
            OutSourceUtoc = UtocPath;
            return true;
        }

        if (OutError.IsEmpty())
        {
            OutError = TEXT("package-data chunk not found in mounted cooked mod UTOCs");
        }
        return false;
    }

    uint64 ComputeLinkerLoadExportHash(
        FLinkerLoad* Linker,
        int32 ExportIndex,
        FString& OutRelativePath)
    {
        OutRelativePath.Reset();
        if (!Linker || !Linker->ExportMap.IsValidIndex(ExportIndex))
        {
            return 0;
        }

        TArray<int32, TInlineAllocator<128>> FullPath;
        int32 PathIndex = ExportIndex;
        FullPath.Push(PathIndex);
        while (Linker->ExportMap[PathIndex].OuterIndex.IsExport())
        {
            PathIndex = Linker->ExportMap[PathIndex].OuterIndex.ToExport();
            if (!Linker->ExportMap.IsValidIndex(PathIndex))
            {
                return 0;
            }
            FullPath.Push(PathIndex);
        }

        TStringBuilder<256> RelativePath;
        while (!FullPath.IsEmpty())
        {
            TCHAR NameBuffer[FName::StringBufferSize];
            const uint32 NameLen =
                Linker->ExportMap[FullPath.Pop(EAllowShrinking::No)]
                    .ObjectName.ToString(NameBuffer);
            for (uint32 Index = 0; Index < NameLen; ++Index)
            {
                NameBuffer[Index] = TChar<TCHAR>::ToLower(NameBuffer[Index]);
            }
            RelativePath.AppendChar(TEXT('/'));
            RelativePath.Append(FStringView(NameBuffer, NameLen));
        }

        if (RelativePath.Len() <= 1)
        {
            return 0;
        }

        OutRelativePath = RelativePath.ToString();
        return CityHash64(
            reinterpret_cast<const char*>(RelativePath.GetData() + 1),
            (RelativePath.Len() - 1) * sizeof(TCHAR));
    }

    // Hash a live UObject using the exact UE5.7 package-relative public-export
    // path algorithm. Unlike ComputeLinkerLoadExportHash this does not require
    // the object to still have an FObjectExport entry. v6 also uses this to
    // distinguish an editor-regenerated live object from a genuinely absent
    // cooked/SDK symbol. The package name itself is intentionally excluded.
    uint64 ComputeLiveObjectExportHash(
        UObject* Object,
        UPackage* ExpectedPackage,
        FString& OutRelativePath)
    {
        OutRelativePath.Reset();
        if (!Object || !ExpectedPackage || Object == ExpectedPackage ||
            Object->GetOutermost() != ExpectedPackage)
        {
            return 0;
        }

        TArray<FName, TInlineAllocator<64>> PathComponents;
        UObject* Cursor = Object;
        while (Cursor && Cursor != ExpectedPackage)
        {
            PathComponents.Add(Cursor->GetFName());
            Cursor = Cursor->GetOuter();
        }
        if (Cursor != ExpectedPackage || PathComponents.IsEmpty())
        {
            return 0;
        }

        TStringBuilder<256> RelativePath;
        for (int32 PathIndex = PathComponents.Num() - 1; PathIndex >= 0; --PathIndex)
        {
            TCHAR NameBuffer[FName::StringBufferSize];
            const uint32 NameLen = PathComponents[PathIndex].ToString(NameBuffer);
            for (uint32 Index = 0; Index < NameLen; ++Index)
            {
                NameBuffer[Index] = TChar<TCHAR>::ToLower(NameBuffer[Index]);
            }
            RelativePath.AppendChar(TEXT('/'));
            RelativePath.Append(FStringView(NameBuffer, NameLen));
        }

        if (RelativePath.Len() <= 1)
        {
            return 0;
        }

        OutRelativePath = RelativePath.ToString();
        return CityHash64(
            reinterpret_cast<const char*>(RelativePath.GetData() + 1),
            (RelativePath.Len() - 1) * sizeof(TCHAR));
    }

    bool ValidateZenDependencyBundleLayout(
        const FDiagnosticZenHeaderView& Header)
    {
        const int32 ExpectedHeaderCount =
            Header.ExportMap.Num() + Header.CellExportCount;
        bool bValid =
            Header.bHasDependencyBundles &&
            Header.DependencyBundleHeaders.Num() == ExpectedHeaderCount &&
            (!Header.DependencyBundleHeaders.IsEmpty() ||
             Header.DependencyBundleEntries.IsEmpty());

        uint64 ExpectedEntryIndex = 0;
        for (const FDependencyBundleHeader& DependencyHeader :
             Header.DependencyBundleHeaders)
        {
            uint64 TotalEntries = 0;
            for (uint32 CommandType = 0;
                 CommandType < FExportBundleEntry::ExportCommandType_Count;
                 ++CommandType)
            {
                for (uint32 DependencyType = 0;
                     DependencyType < FExportBundleEntry::ExportCommandType_Count;
                     ++DependencyType)
                {
                    TotalEntries +=
                        DependencyHeader.EntryCount[CommandType][DependencyType];
                }
            }

            if (DependencyHeader.FirstEntryIndex < 0)
            {
                if (TotalEntries != 0)
                {
                    bValid = false;
                    break;
                }
                continue;
            }

            const uint64 FirstEntry =
                static_cast<uint64>(DependencyHeader.FirstEntryIndex);
            if (FirstEntry != ExpectedEntryIndex ||
                FirstEntry + TotalEntries >
                    static_cast<uint64>(Header.DependencyBundleEntries.Num()))
            {
                bValid = false;
                break;
            }
            ExpectedEntryIndex += TotalEntries;
        }

        return bValid &&
            ExpectedEntryIndex ==
                static_cast<uint64>(Header.DependencyBundleEntries.Num());
    }

    static FString JoinDiagnosticLocalImportIndices(
        const TArray<int32, TInlineAllocator<8>>& Indices)
    {
        FString Result;
        for (int32 Index = 0; Index < Indices.Num(); ++Index)
        {
            if (Index > 0)
            {
                Result += TEXT(",");
            }
            Result += FString::FromInt(Indices[Index]);
        }
        return Result.IsEmpty() ? TEXT("<none>") : Result;
    }

    void AuditZenDependencyBundleForPackageImport(
        const FDiagnosticZenHeaderView& Header,
        const FString& PackageName,
        const FString& ExportName,
        int32 ExportIndex,
        const TCHAR* FieldName,
        FPackageObjectIndex TargetIndex)
    {
        if (!TargetIndex.IsPackageImport())
        {
            return;
        }

        TArray<int32, TInlineAllocator<8>> MatchingLocalImports;
        for (int32 LocalImportIndex = 0;
             LocalImportIndex < Header.ImportMap.Num();
             ++LocalImportIndex)
        {
            if (Header.ImportMap[LocalImportIndex] == TargetIndex)
            {
                MatchingLocalImports.Add(LocalImportIndex);
            }
        }

        const bool bLayoutValid = ValidateZenDependencyBundleLayout(Header);
        int32 Counts[2][2] = {{0, 0}, {0, 0}};
        int32 TotalImportDependencies = 0;
        int32 MatchingDependencies = 0;
        int32 FirstEntryIndex = -1;

        if (bLayoutValid &&
            Header.DependencyBundleHeaders.IsValidIndex(ExportIndex))
        {
            const FDependencyBundleHeader& DependencyHeader =
                Header.DependencyBundleHeaders[ExportIndex];
            FirstEntryIndex = DependencyHeader.FirstEntryIndex;

            if (FirstEntryIndex >= 0)
            {
                int32 ReadIndex = FirstEntryIndex;
                for (int32 CommandType = 0;
                     CommandType < FExportBundleEntry::ExportCommandType_Count;
                     ++CommandType)
                {
                    for (int32 DependencyType = 0;
                         DependencyType < FExportBundleEntry::ExportCommandType_Count;
                         ++DependencyType)
                    {
                        const uint32 EntryCount =
                            DependencyHeader.EntryCount[CommandType][DependencyType];
                        for (uint32 EntryOffset = 0;
                             EntryOffset < EntryCount;
                             ++EntryOffset)
                        {
                            const FDependencyBundleEntry& Entry =
                                Header.DependencyBundleEntries[ReadIndex++];
                            if (!Entry.LocalImportOrExportIndex.IsImport())
                            {
                                continue;
                            }

                            ++TotalImportDependencies;
                            const int32 LocalImportIndex =
                                Entry.LocalImportOrExportIndex.ToImport();
                            if (MatchingLocalImports.Contains(LocalImportIndex))
                            {
                                ++Counts[CommandType][DependencyType];
                                ++MatchingDependencies;
                            }
                        }
                    }
                }
            }
        }

        const FString LocalImportText =
            JoinDiagnosticLocalImportIndices(MatchingLocalImports);
        const int32 CreatePhaseMatches = Counts[0][0] + Counts[0][1];
        const int32 SerializePhaseMatches = Counts[1][0] + Counts[1][1];

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_DIAG BP_DEP_BUNDLE | package='%s' | export='%s' | exportIndex=%d | field=%s | value=0x%016llX | layoutValid=%s | localImportSlots=%d[%s] | firstEntry=%d | importDeps=%d | matchingDeps=%d | createToCreate=%d | createToSerialize=%d | serializeToCreate=%d | serializeToSerialize=%d | createPhaseCoverage=%d | serializePhaseCoverage=%d | createBeforeFieldResolve=%s"),
            *PackageName,
            *ExportName,
            ExportIndex,
            FieldName,
            static_cast<unsigned long long>(TargetIndex.Value()),
            bLayoutValid ? TEXT("YES") : TEXT("NO"),
            MatchingLocalImports.Num(),
            *LocalImportText,
            FirstEntryIndex,
            TotalImportDependencies,
            MatchingDependencies,
            Counts[0][0],
            Counts[0][1],
            Counts[1][0],
            Counts[1][1],
            CreatePhaseMatches,
            SerializePhaseMatches,
            CreatePhaseMatches > 0 ? TEXT("YES") : TEXT("NO"));
    }

    int32 PruneZenDependenciesForLocalImports(
        FDiagnosticZenHeaderView& Header,
        const TSet<int32>& LocalImportIndices)
    {
        if (LocalImportIndices.IsEmpty() ||
            !ValidateZenDependencyBundleLayout(Header))
        {
            return 0;
        }

        TArray<FDependencyBundleHeader> OriginalHeaders;
        OriginalHeaders.Append(
            Header.DependencyBundleHeaders.GetData(),
            Header.DependencyBundleHeaders.Num());
        TArray<FDependencyBundleEntry> OriginalEntries;
        OriginalEntries.Append(
            Header.DependencyBundleEntries.GetData(),
            Header.DependencyBundleEntries.Num());

        FDependencyBundleHeader* MutableHeaders =
            const_cast<FDependencyBundleHeader*>(
                Header.DependencyBundleHeaders.GetData());
        FDependencyBundleEntry* MutableEntries =
            const_cast<FDependencyBundleEntry*>(
                Header.DependencyBundleEntries.GetData());

        int32 WriteIndex = 0;
        int32 Pruned = 0;
        for (int32 HeaderIndex = 0;
             HeaderIndex < OriginalHeaders.Num();
             ++HeaderIndex)
        {
            const FDependencyBundleHeader& OriginalHeader =
                OriginalHeaders[HeaderIndex];
            FDependencyBundleHeader RebuiltHeader = OriginalHeader;
            FMemory::Memzero(
                RebuiltHeader.EntryCount,
                sizeof(RebuiltHeader.EntryCount));

            if (OriginalHeader.FirstEntryIndex < 0)
            {
                RebuiltHeader.FirstEntryIndex = -1;
                MutableHeaders[HeaderIndex] = RebuiltHeader;
                continue;
            }

            int32 ReadIndex = OriginalHeader.FirstEntryIndex;
            const int32 FirstWrittenEntry = WriteIndex;
            int32 KeptForHeader = 0;

            for (uint32 CommandType = 0;
                 CommandType < FExportBundleEntry::ExportCommandType_Count;
                 ++CommandType)
            {
                for (uint32 DependencyType = 0;
                     DependencyType < FExportBundleEntry::ExportCommandType_Count;
                     ++DependencyType)
                {
                    const uint32 OriginalCount =
                        OriginalHeader.EntryCount[CommandType][DependencyType];
                    uint32 KeptCount = 0;

                    for (uint32 EntryOffset = 0;
                         EntryOffset < OriginalCount;
                         ++EntryOffset)
                    {
                        const FDependencyBundleEntry& Entry =
                            OriginalEntries[ReadIndex++];
                        bool bPrune = false;
                        if (Entry.LocalImportOrExportIndex.IsImport())
                        {
                            const int32 LocalImportIndex =
                                Entry.LocalImportOrExportIndex.ToImport();
                            bPrune =
                                LocalImportIndices.Contains(LocalImportIndex);
                        }

                        if (bPrune)
                        {
                            ++Pruned;
                            continue;
                        }

                        MutableEntries[WriteIndex++] = Entry;
                        ++KeptCount;
                        ++KeptForHeader;
                    }

                    RebuiltHeader.EntryCount[CommandType][DependencyType] =
                        KeptCount;
                }
            }

            RebuiltHeader.FirstEntryIndex =
                KeptForHeader > 0 ? FirstWrittenEntry : -1;
            MutableHeaders[HeaderIndex] = RebuiltHeader;
        }

        for (int32 EntryIndex = WriteIndex;
             EntryIndex < Header.DependencyBundleEntries.Num();
             ++EntryIndex)
        {
            MutableEntries[EntryIndex] = FDependencyBundleEntry();
        }
        return Pruned;
    }
}
