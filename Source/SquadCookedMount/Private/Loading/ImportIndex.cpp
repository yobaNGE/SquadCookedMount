#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    // External-package bookkeeping for the JIT cross-loader bridge.
    TSet<FPackageId> GSCMExternalPackageIds;
}

using namespace SquadCookedMount;

bool FSquadCookedMountModule::BuildCrossLoaderImportIndex()
{
#if WITH_EDITOR
    if (bCrossLoaderImportIndexReady)
    {
        return true;
    }

    CrossLoaderParentPackageIds.Reset();
    CrossLoaderParentPackageNames.Reset();
    CrossLoaderParentPublicHashes.Reset();
    CrossLoaderParentHashConsumers.Reset();
    CrossLoaderSuperParentPublicHashes.Reset();
    CrossLoaderNonSuperParentPublicHashes.Reset();
    ExternalPackageNameToId.Reset();
    ExternalPackageImportedPackageIds.Reset();
    ExternalPackageSourceUtocs.Reset();
    ExternalPackagesWithSuperImports.Reset();
    ExternalPackageCrossLoaderParents.Reset();
    ExternalPackageStockUFunctionSuperParents.Reset();
    EditorSuperOverlayParentHashes.Reset();
    CrossLoaderRefreshAttempts.Reset();
    SquadCookedMount::GSCMExternalPackageIds.Reset();

    if (MountedPakPaths.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX LINKER_REINDEX index: no mounted external paks are available."));
        return false;
    }

    TArray<FCookZenContainerSource> Sources;
    uint32 Sequence = 0;
    for (const FString& PakPath : MountedPakPaths)
    {
        AddCookContainerSourcesForPak(
            PakPath,
            100,
            Sequence,
            Sources);
    }

    Sources.Sort(
        [](const FCookZenContainerSource& A,
           const FCookZenContainerSource& B)
        {
            if (A.Order != B.Order)
            {
                return A.Order > B.Order;
            }
            return A.Sequence > B.Sequence;
        });

    TMap<FPackageId, FCookZenSnapshotEntry> AllEntries;
    TMap<FPackageId, TArray<FPackageId>> OptionalImports;
    TMap<FPackageId, FCookZenRedirect> Redirects;
    int32 ParsedContainers = 0;
    int32 FailedContainers = 0;

    for (const FCookZenContainerSource& Source : Sources)
    {
        FIoContainerHeader ContainerHeader;
        FString Error;
        if (!ReadCookContainerHeader(
                Source.UtocPath,
                ContainerHeader,
                Error))
        {
            ++FailedContainers;
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("SCM_FIX LINKER_REINDEX index: container header read failed | '%s' | %s"),
                *Source.UtocPath,
                *Error);
            continue;
        }

        int32 NewEntries = 0;
        if (!CopyCookContainerEntries(
                Source,
                ContainerHeader,
                AllEntries,
                OptionalImports,
                Redirects,
                NewEntries))
        {
            ++FailedContainers;
            continue;
        }
        ++ParsedContainers;
    }

    if (AllEntries.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX LINKER_REINDEX index: no external package-store entries were reconstructed | parsedContainers=%d failedContainers=%d"),
            ParsedContainers,
            FailedContainers);
        return false;
    }

    TSet<FPackageId> ExternalPackageIds;
    ExternalPackageIds.Reserve(AllEntries.Num());
    for (const TPair<FPackageId, FCookZenSnapshotEntry>& Pair : AllEntries)
    {
        ExternalPackageIds.Add(Pair.Key);
    }
    SquadCookedMount::GSCMExternalPackageIds = ExternalPackageIds;

    if (!IsRunningCommandlet())
    {
        CookedDependencies.Reset();
        NestedTemplateParents.Reset();
        for (const auto& Pair : AllEntries)
        {
            for (FPackageId Imported : Pair.Value.Data.ImportedPackageIds)
            {
                if (ExternalPackageIds.Contains(Imported))
                {
                    CookedDependencies.FindOrAdd(Pair.Key).Add(Imported);
                }
            }
        }
    }

    // A package whose PackageStore entry imports only other mounted external
    // packages cannot have a mixed Zen -> LinkerLoad object reference. Skip
    // its package header entirely; this keeps the generic scan practical even
    // for 20k+ package mods dominated by textures/meshes.
    TMap<FString, TArray<FPackageId>> PackagesBySourceUtoc;
    int32 CandidateHeaders = 0;
    for (const TPair<FPackageId, FCookZenSnapshotEntry>& Pair : AllEntries)
    {
        bool bHasPotentialCrossLoaderImport = false;
        for (const FPackageId ImportedId : Pair.Value.Data.ImportedPackageIds)
        {
            if (ImportedId.IsValid() && !ExternalPackageIds.Contains(ImportedId))
            {
                bHasPotentialCrossLoaderImport = true;
                break;
            }
        }
        if (bHasPotentialCrossLoaderImport)
        {
            PackagesBySourceUtoc.FindOrAdd(Pair.Value.SourceUtoc).Add(Pair.Key);
            ++CandidateHeaders;
        }
    }

    int32 ScannedHeaders = 0;
    int32 FailedHeaders = 0;
    int32 ObjectImportRefs = 0;
    int32 CrossLoaderObjectRefs = 0;
    int32 PackagesWithCrossLoaderRefs = 0;
    int32 ResolvedParentNames = 0;
    int32 InvalidPackageImportRefs = 0;

    // Record the exact stock LinkerLoad packages used as UFunction supers by
    // each external Zen package. The JIT preflight first-loads only this set;
    // ordinary class/template parents stay under AsyncLoading2 scheduling.
    int32 StockUFunctionSuperEdges = 0;
    TSet<FPackageId> ExternalPackagesWithStockUFunctionSupers;
    const FString FunctionClassPath = UFunction::StaticClass()->GetPathName();
    const FPackageObjectIndex FunctionClassIndex =
        FPackageObjectIndex::FromScriptPath(
            FStringView(*FunctionClassPath, FunctionClassPath.Len()));

    TMap<FGuid, FAES::FAESKey> DecryptionKeys;

    for (TPair<FString, TArray<FPackageId>>& SourcePair : PackagesBySourceUtoc)
    {
        FIoStoreReader Reader;
        const FIoStatus InitStatus = Reader.Initialize(
            SquadCookedMount::RemoveUtocExtension(SourcePair.Key),
            DecryptionKeys);
        if (!InitStatus.IsOk())
        {
            FailedHeaders += SourcePair.Value.Num();
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("SCM_FIX LINKER_REINDEX index: package reader init failed | '%s' | %s"),
                *SourcePair.Key,
                *InitStatus.ToString());
            continue;
        }

        for (const FPackageId ExternalPackageId : SourcePair.Value)
        {
            const FCookZenSnapshotEntry* Snapshot =
                AllEntries.Find(ExternalPackageId);
            if (!Snapshot)
            {
                ++FailedHeaders;
                continue;
            }

            const FIoChunkId ChunkId = CreatePackageDataChunkId(ExternalPackageId);
            TIoStatusOr<FIoBuffer> SummaryResult = Reader.Read(
                ChunkId,
                FIoReadOptions(0, sizeof(FZenPackageSummary)));
            if (!SummaryResult.IsOk())
            {
                ++FailedHeaders;
                continue;
            }

            FIoBuffer SummaryBuffer = SummaryResult.ConsumeValueOrDie();
            if (SummaryBuffer.DataSize() < sizeof(FZenPackageSummary))
            {
                ++FailedHeaders;
                continue;
            }

            FZenPackageSummary Summary;
            FMemory::Memcpy(
                &Summary,
                SummaryBuffer.Data(),
                sizeof(FZenPackageSummary));

            static constexpr uint32 MaxReasonableZenHeaderSize = 64u * 1024u * 1024u;
            if (Summary.HeaderSize < sizeof(FZenPackageSummary) ||
                Summary.HeaderSize > MaxReasonableZenHeaderSize)
            {
                ++FailedHeaders;
                continue;
            }

            TIoStatusOr<FIoBuffer> HeaderResult = Reader.Read(
                ChunkId,
                FIoReadOptions(0, Summary.HeaderSize));
            if (!HeaderResult.IsOk())
            {
                ++FailedHeaders;
                continue;
            }

            FIoBuffer HeaderBuffer = HeaderResult.ConsumeValueOrDie();
            if (HeaderBuffer.DataSize() < Summary.HeaderSize ||
                HeaderBuffer.DataSize() > static_cast<uint64>(MAX_int32))
            {
                ++FailedHeaders;
                continue;
            }

            TArray<uint8> HeaderBytes;
            HeaderBytes.SetNumUninitialized(static_cast<int32>(HeaderBuffer.DataSize()));
            FMemory::Memcpy(
                HeaderBytes.GetData(),
                HeaderBuffer.Data(),
                HeaderBuffer.DataSize());

            SquadCookedMount::FDiagnosticZenHeaderView Header;
            FString ParseError;
            if (!SquadCookedMount::ParseDiagnosticZenHeader(
                    HeaderBytes,
                    Header,
                    ParseError))
            {
                ++FailedHeaders;
                continue;
            }

            ++ScannedHeaders;
            if (!Header.PackageName.IsNone())
            {
                ExternalPackageNameToId.Add(Header.PackageName, ExternalPackageId);
                // Cache the exact imported-package ordering that was used below to
                // classify PackageImport references. Overlay preparation must use
                // this same ordering; querying the live FPackageStore again during
                // startup can return an empty entry even though the reconstructed
                // container snapshot is complete.
                ExternalPackageImportedPackageIds.Add(
                    ExternalPackageId,
                    Snapshot->Data.ImportedPackageIds);
                ExternalPackageSourceUtocs.Add(
                    ExternalPackageId, Snapshot->SourceUtoc);
            }

            if (!bCookCommandletMode && !Header.PackageName.IsNone())
            {
                for (const FExportMapEntry& Export : Header.ExportMap)
                {
                    if (Export.ClassIndex != FunctionClassIndex ||
                        !Export.SuperIndex.IsPackageImport())
                    {
                        continue;
                    }

                    const FPackageImportReference SuperRef =
                        Export.SuperIndex.ToPackageImportRef();
                    const uint32 ParentIndex = SuperRef.GetImportedPackageIndex();
                    const uint32 HashIndex =
                        SuperRef.GetImportedPublicExportHashIndex();
                    if (ParentIndex >= static_cast<uint32>(
                            Snapshot->Data.ImportedPackageIds.Num()) ||
                        HashIndex >= static_cast<uint32>(
                            Header.ImportedPublicExportHashes.Num()))
                    {
                        continue;
                    }

                    const FPackageId ParentPackageId =
                        Snapshot->Data.ImportedPackageIds[ParentIndex];
                    if (!ParentPackageId.IsValid() ||
                        ParentPackageId == ExternalPackageId ||
                        ExternalPackageIds.Contains(ParentPackageId))
                    {
                        continue;
                    }

                    ExternalPackageStockUFunctionSuperParents
                        .FindOrAdd(ExternalPackageId)
                        .AddUnique(ParentPackageId);
                    ExternalPackagesWithStockUFunctionSupers.Add(ExternalPackageId);
                    ++StockUFunctionSuperEdges;
                }
            }

            TArray<FPackageId> CrossParents;
            auto RegisterObjectIndex =
                [this,
                 &ExternalPackageIds,
                 &Snapshot,
                 &Header,
                 &CrossParents,
                 &ObjectImportRefs,
                 &CrossLoaderObjectRefs,
                 &ResolvedParentNames,
                 &InvalidPackageImportRefs,
                 ExternalPackageId]
                (const FPackageObjectIndex& ObjectIndex, bool bSuperIndex)
                {
                    if (!ObjectIndex.IsPackageImport())
                    {
                        return;
                    }

                    ++ObjectImportRefs;
                    const FPackageImportReference ImportRef =
                        ObjectIndex.ToPackageImportRef();
                    const uint32 ImportedPackageIndex =
                        ImportRef.GetImportedPackageIndex();
                    const uint32 PublicHashIndex =
                        ImportRef.GetImportedPublicExportHashIndex();

                    if (ImportedPackageIndex >=
                            static_cast<uint32>(Snapshot->Data.ImportedPackageIds.Num()) ||
                        PublicHashIndex >=
                            static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
                    {
                        ++InvalidPackageImportRefs;
                        return;
                    }

                    const FPackageId ParentPackageId =
                        Snapshot->Data.ImportedPackageIds[ImportedPackageIndex];
                    if (!ParentPackageId.IsValid() ||
                        ExternalPackageIds.Contains(ParentPackageId))
                    {
                        return;
                    }

                    const uint64 ParentPublicExportHash =
                        Header.ImportedPublicExportHashes[PublicHashIndex];
                    if (ParentPublicExportHash == 0)
                    {
                        ++InvalidPackageImportRefs;
                        return;
                    }

                    ++CrossLoaderObjectRefs;
                    CrossLoaderParentPackageIds.Add(ParentPackageId);
                    CrossLoaderParentPublicHashes
                        .FindOrAdd(ParentPackageId)
                        .Add(ParentPublicExportHash);
                    if (!Header.PackageName.IsNone())
                    {
                        CrossLoaderParentHashConsumers
                            .FindOrAdd(ParentPackageId)
                            .FindOrAdd(ParentPublicExportHash)
                            .Add(ExternalPackageId, Header.PackageName);
                    }
                    if (bSuperIndex)
                    {
                        CrossLoaderSuperParentPublicHashes
                            .FindOrAdd(ParentPackageId)
                            .Add(ParentPublicExportHash);
                    }
                    else
                    {
                        CrossLoaderNonSuperParentPublicHashes
                            .FindOrAdd(ParentPackageId)
                            .Add(ParentPublicExportHash);
                    }
                    CrossParents.AddUnique(ParentPackageId);

                    FName ParentName = NAME_None;
                    if (Header.ImportedPackageNames.IsValidIndex(
                            static_cast<int32>(ImportedPackageIndex)))
                    {
                        ParentName = Header.ImportedPackageNames[ImportedPackageIndex];
                    }
#if WITH_PACKAGEID_NAME_MAP
                    if (ParentName.IsNone())
                    {
                        ParentName = ParentPackageId.GetName();
                    }
#endif
                    if (!ParentName.IsNone() &&
                        !CrossLoaderParentPackageNames.Contains(ParentPackageId))
                    {
                        CrossLoaderParentPackageNames.Add(ParentPackageId, ParentName);
                        ++ResolvedParentNames;
                    }

                };

            // ImportMap covers object references serialized inside export data.
            // ExportMap indices additionally cover object construction metadata
            // (Outer/Class/Super/Template), including Blueprint component
            // archetypes such as NavmeshComponent and VehicleArmorTarget.
            for (const FPackageObjectIndex& ImportIndex : Header.ImportMap)
            {
                RegisterObjectIndex(ImportIndex, false);
            }
            for (const FExportMapEntry& Export : Header.ExportMap)
            {
                RegisterObjectIndex(Export.OuterIndex, false);
                RegisterObjectIndex(Export.ClassIndex, false);
                RegisterObjectIndex(Export.SuperIndex, true);
                if (Export.SuperIndex.IsPackageImport())
                {
                    ExternalPackagesWithSuperImports.Add(ExternalPackageId);
                }
                RegisterObjectIndex(Export.TemplateIndex, false);
                if (!bCookCommandletMode && Export.TemplateIndex.IsPackageImport() && Export.OuterIndex.IsExport())
                {
                    const uint32 Outer = Export.OuterIndex.ToExport();
                    const auto Ref = Export.TemplateIndex.ToPackageImportRef();
                    const auto& Imports = Snapshot->Data.ImportedPackageIds;
                    if (Outer < static_cast<uint32>(Header.ExportMap.Num()) &&
                        Header.ExportMap[Outer].OuterIndex.IsExport() &&
                        Ref.GetImportedPackageIndex() < static_cast<uint32>(Imports.Num()) &&
                        Ref.GetImportedPublicExportHashIndex() < static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
                    {
                        const FPackageId Parent = Imports[Ref.GetImportedPackageIndex()];
                        if (Parent.IsValid() && !ExternalPackageIds.Contains(Parent))
                        {
                            NestedTemplateParents.FindOrAdd(ExternalPackageId).AddUnique(Parent);
                        }
                    }
                }
            }

            if (!CrossParents.IsEmpty())
            {
                ++PackagesWithCrossLoaderRefs;
                ExternalPackageCrossLoaderParents.Add(
                    ExternalPackageId,
                    MoveTemp(CrossParents));
            }
        }
    }

    int32 EditorInitialFunctionSuperHashes = 0;
    int32 EditorInitialFunctionSuperPackages = 0;
    if (!bCookCommandletMode)
    {
        for (const TPair<FPackageId, TSet<uint64>>& Pair :
             CrossLoaderSuperParentPublicHashes)
        {
            const FPackageId ParentPackageId = Pair.Key;
            FName ParentPackageName = NAME_None;
            if (const FName* KnownName =
                    CrossLoaderParentPackageNames.Find(ParentPackageId))
            {
                ParentPackageName = *KnownName;
            }
#if WITH_PACKAGEID_NAME_MAP
            if (ParentPackageName.IsNone())
            {
                ParentPackageName = ParentPackageId.GetName();
            }
#endif
            if (ParentPackageName.IsNone())
            {
                continue;
            }

            UPackage* ParentPackage = FindPackage(
                nullptr,
                *ParentPackageName.ToString());
            FLinkerLoad* ParentLinker =
                ParentPackage ? ParentPackage->GetLinker() : nullptr;
            if (!ParentPackage || !ParentLinker)
            {
                continue;
            }

            TMap<uint64, UFunction*> UniqueFunctions;
            TSet<uint64> AmbiguousFunctionHashes;
            auto AddFunctionCandidate =
                [&UniqueFunctions, &AmbiguousFunctionHashes](
                    uint64 Hash,
                    UFunction* Function)
                {
                    if (!Hash || !Function ||
                        AmbiguousFunctionHashes.Contains(Hash))
                    {
                        return;
                    }

                    if (UFunction** Existing = UniqueFunctions.Find(Hash))
                    {
                        if (*Existing != Function)
                        {
                            UniqueFunctions.Remove(Hash);
                            AmbiguousFunctionHashes.Add(Hash);
                        }
                        return;
                    }
                    UniqueFunctions.Add(Hash, Function);
                };

            for (int32 ExportIndex = 0;
                 ExportIndex < ParentLinker->ExportMap.Num();
                 ++ExportIndex)
            {
                FString RelativePath;
                const uint64 Hash =
                    SquadCookedMount::ComputeLinkerLoadExportHash(
                        ParentLinker,
                        ExportIndex,
                        RelativePath);
                if (!Hash || !Pair.Value.Contains(Hash))
                {
                    continue;
                }

                const FObjectExport& ParentExport =
                    ParentLinker->ExportMap[ExportIndex];
                UFunction* Function = Cast<UFunction>(ParentExport.Object);
                if (!Function || Function->IsUnreachable() ||
                    Function->GetOutermost() != ParentPackage)
                {
                    continue;
                }
                AddFunctionCandidate(Hash, Function);
            }

            // Include regenerated functions that no longer have an ExportMap
            // slot (linkerIndex=-1). This is read-only and does not touch the
            // vanilla package lifecycle.
            ForEachObjectWithOuter(
                ParentPackage,
                [ParentPackage, &Pair, &AddFunctionCandidate](UObject* Object)
                {
                    UFunction* Function = Cast<UFunction>(Object);
                    if (!Function || Function->IsUnreachable() ||
                        Function->GetOutermost() != ParentPackage)
                    {
                        return;
                    }

                    FString RelativePath;
                    const uint64 Hash =
                        SquadCookedMount::ComputeLiveObjectExportHash(
                            Function,
                            ParentPackage,
                            RelativePath);
                    if (Hash && Pair.Value.Contains(Hash))
                    {
                        AddFunctionCandidate(Hash, Function);
                    }
                },
                /* bIncludeNestedObjects */ true);

            int32 AddedForPackage = 0;
            const TSet<uint64>* NonSuperHashes =
                CrossLoaderNonSuperParentPublicHashes.Find(ParentPackageId);
            for (const TPair<uint64, UFunction*>& FunctionPair : UniqueFunctions)
            {
                if (NonSuperHashes && NonSuperHashes->Contains(FunctionPair.Key))
                {
                    continue;
                }
                TSet<uint64>& OverlayHashes =
                    EditorSuperOverlayParentHashes.FindOrAdd(ParentPackageId);
                if (!OverlayHashes.Contains(FunctionPair.Key))
                {
                    OverlayHashes.Add(FunctionPair.Key);
                    ++EditorInitialFunctionSuperHashes;
                    ++AddedForPackage;
                }
            }
            if (AddedForPackage > 0)
            {
                ++EditorInitialFunctionSuperPackages;
            }
        }
    }

    bCrossLoaderImportIndexReady = ScannedHeaders > 0;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_FIX LINKER_REINDEX INDEX_READY | externalPackages=%d | candidateHeaders=%d | scannedHeaders=%d | failedHeaders=%d | objectImportRefs=%d | crossLoaderRefs=%d | externalPackagesWithCrossRefs=%d | uniqueParentPackages=%d | resolvedParentNames=%d | invalidRefs=%d | editorFunctionSuperPackages=%d | editorFunctionSuperHashes=%d | externalPackagesWithStockUFunctionSupers=%d | stockUFunctionSuperEdges=%d | preparation=ON_DEMAND | parsedContainers=%d failedContainers=%d | hardcodedAssets=NO"),
        AllEntries.Num(),
        CandidateHeaders,
        ScannedHeaders,
        FailedHeaders,
        ObjectImportRefs,
        CrossLoaderObjectRefs,
        PackagesWithCrossLoaderRefs,
        CrossLoaderParentPackageIds.Num(),
        ResolvedParentNames,
        InvalidPackageImportRefs,
        EditorInitialFunctionSuperPackages,
        EditorInitialFunctionSuperHashes,
        ExternalPackagesWithStockUFunctionSupers.Num(),
        StockUFunctionSuperEdges,
        ParsedContainers,
        FailedContainers);

    return bCrossLoaderImportIndexReady;
#else
    return false;
#endif
}
