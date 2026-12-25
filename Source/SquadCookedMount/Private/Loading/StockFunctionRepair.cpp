#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    // v6.8.10: repair the exact second-order stock Blueprint failure proven
    // by two UEMinidumps. A failed stock UFunction can have a valid
    // SuperStruct while its executable Script still contains:
    //   EX_LocalFinalFunction <nullptr> EX_EndFunctionParms
    //
    // Do not trust FObjectExport::Object identity as the sole proof. Blueprint
    // regeneration can replace the live object while the LinkerLoad still owns
    // the failed cooked export. Bind a live UFunction to that failed export by
    // BOTH the normalized package-relative path and the public-export CityHash.
    // This is the same identity domain used by the generic super overlay.
    static UFunction* FindUniqueLiveUFunctionByExactPathHash(
        UPackage* Package,
        uint64 PublicExportHash,
        const FString& RelativePath,
        int32& OutMatches)
    {
        OutMatches = 0;
        if (!Package || PublicExportHash == 0 || RelativePath.IsEmpty())
        {
            return nullptr;
        }

        UFunction* Result = nullptr;
        ForEachObjectWithOuter(
            Package,
            [Package,
             PublicExportHash,
             &RelativePath,
             &OutMatches,
             &Result](UObject* Object)
            {
                UFunction* Function = Cast<UFunction>(Object);
                if (!Function || Function->IsUnreachable() ||
                    Function->GetOutermost() != Package)
                {
                    return;
                }

                FString CandidateRelativePath;
                const uint64 CandidateHash =
                    ComputeLiveObjectExportHash(
                        Function,
                        Package,
                        CandidateRelativePath);
                if (CandidateHash != PublicExportHash ||
                    !CandidateRelativePath.Equals(
                        RelativePath,
                        ESearchCase::IgnoreCase))
                {
                    return;
                }

                ++OutMatches;
                if (!Result)
                {
                    Result = Function;
                }
            },
            /* bIncludeNestedObjects */ true);

        return OutMatches == 1 ? Result : nullptr;
    }

    static bool FindUniqueFailedLinkerExportForFunction(
        UFunction* Function,
        int32& OutExportIndex,
        uint64& OutPublicExportHash,
        FString& OutRelativePath,
        FString& OutFailureReason)
    {
        OutExportIndex = INDEX_NONE;
        OutPublicExportHash = 0;
        OutRelativePath.Reset();
        OutFailureReason.Reset();

        if (!Function || Function->IsUnreachable())
        {
            OutFailureReason = TEXT("invalid_function");
            return false;
        }

        UPackage* FunctionPackage = Function->GetOutermost();
        if (!FunctionPackage)
        {
            OutFailureReason = TEXT("missing_function_package");
            return false;
        }

        const FPackageId FunctionPackageId =
            FPackageId::FromName(FunctionPackage->GetFName());
        if (GSCMExternalPackageIds.Contains(FunctionPackageId))
        {
            OutFailureReason = TEXT("external_package_not_stock");
            return false;
        }

        FLinkerLoad* Linker = FunctionPackage->GetLinker();
        if (!Linker)
        {
            OutFailureReason = TEXT("missing_linker");
            return false;
        }

        FString LiveRelativePath;
        const uint64 LivePublicExportHash =
            ComputeLiveObjectExportHash(
                Function,
                FunctionPackage,
                LiveRelativePath);
        if (LivePublicExportHash == 0 || LiveRelativePath.IsEmpty())
        {
            OutFailureReason = TEXT("invalid_live_path_hash");
            return false;
        }

        int32 LiveIdentityMatches = 0;
        UFunction* UniqueLiveIdentity =
            FindUniqueLiveUFunctionByExactPathHash(
                FunctionPackage,
                LivePublicExportHash,
                LiveRelativePath,
                LiveIdentityMatches);
        if (LiveIdentityMatches != 1 || UniqueLiveIdentity != Function)
        {
            OutFailureReason = TEXT("ambiguous_live_path_hash_identity");
            return false;
        }

        int32 ExactFailedMatches = 0;
        int32 ExactFailedExportIndex = INDEX_NONE;
        for (int32 ExportIndex = 0;
             ExportIndex < Linker->ExportMap.Num();
             ++ExportIndex)
        {
            const FObjectExport& Export = Linker->ExportMap[ExportIndex];
            if (!Export.bExportLoadFailed)
            {
                continue;
            }

            FString ExportRelativePath;
            const uint64 ExportPublicHash =
                ComputeLinkerLoadExportHash(
                    Linker,
                    ExportIndex,
                    ExportRelativePath);
            if (ExportPublicHash != LivePublicExportHash ||
                !ExportRelativePath.Equals(
                    LiveRelativePath,
                    ESearchCase::IgnoreCase))
            {
                continue;
            }

            ++ExactFailedMatches;
            ExactFailedExportIndex = ExportIndex;
        }

        if (ExactFailedMatches == 0)
        {
            OutFailureReason = TEXT("no_exact_failed_export_path_hash");
            return false;
        }
        if (ExactFailedMatches != 1)
        {
            OutFailureReason = TEXT("ambiguous_failed_export_path_hash");
            return false;
        }
        OutExportIndex = ExactFailedExportIndex;
        OutPublicExportHash = LivePublicExportHash;
        OutRelativePath = MoveTemp(LiveRelativePath);
        return true;
    }

    static void LogStockUFunctionNullSuperSkipped(
        UFunction* Function,
        const FString& TriggerPackageName,
        int32 ChainDepth,
        const FString& Reason,
        int32 FailedExportIndex,
        uint64 PublicExportHash,
        const FString& RelativePath)
    {
        if (!IsVerboseSCMDiagnosticsEnabled())
        {
            return;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX STOCK_UFUNCTION_NULL_SUPER_REPAIR_SKIPPED | triggerPackage='%s' | depth=%d | function='%s' | functionPackage='%s' | linkerExport=%d | publicHash=0x%016llX | relative='%s' | reason='%s' | mutation=NO"),
            *TriggerPackageName,
            ChainDepth,
            Function ? *Function->GetPathName() : TEXT("<null>"),
            (Function && Function->GetOutermost())
                ? *Function->GetOutermost()->GetName()
                : TEXT("<null>"),
            FailedExportIndex,
            static_cast<unsigned long long>(PublicExportHash),
            RelativePath.IsEmpty() ? TEXT("<none>") : *RelativePath,
            Reason.IsEmpty() ? TEXT("unspecified") : *Reason);
    }

    static bool TryRepairStockUFunctionNullSuperCall(
        UFunction* Function,
        const FString& TriggerPackageName,
        int32 ChainDepth,
        UFunction*& OutSuperFunction,
        FString& OutStopReason)
    {
        OutSuperFunction = nullptr;
        OutStopReason.Reset();

        int32 FailedExportIndex = INDEX_NONE;
        uint64 PublicExportHash = 0;
        FString RelativePath;
        if (!FindUniqueFailedLinkerExportForFunction(
                Function,
                FailedExportIndex,
                PublicExportHash,
                RelativePath,
                OutStopReason))
        {
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }

        UFunction* SuperFunction =
            Cast<UFunction>(Function->GetSuperStruct());
        if (!SuperFunction || SuperFunction->IsUnreachable() ||
            SuperFunction == Function)
        {
            OutStopReason = TEXT("missing_or_invalid_super_function");
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }
        if (Function->GetFName() != SuperFunction->GetFName())
        {
            OutStopReason = TEXT("super_function_name_mismatch");
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }

        TArray<uint8>& Script = Function->Script;
        constexpr int32 OpcodeOffset = 0;
        constexpr int32 PointerOffset = 1;
        const int32 EndParmsOffset =
            PointerOffset + static_cast<int32>(sizeof(UPTRINT));
        if (Script.Num() <= EndParmsOffset)
        {
            OutStopReason = TEXT("script_too_small");
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }
        if (Script[OpcodeOffset] != EX_LocalFinalFunction ||
            Script[EndParmsOffset] != EX_EndFunctionParms)
        {
            OutStopReason = TEXT("script_shape_mismatch");
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }

        UPTRINT ExistingTarget = 0;
        FMemory::Memcpy(
            &ExistingTarget,
            Script.GetData() + PointerOffset,
            sizeof(ExistingTarget));
        if (ExistingTarget != 0)
        {
            OutStopReason = TEXT("operand_already_nonnull");
            LogStockUFunctionNullSuperSkipped(
                Function,
                TriggerPackageName,
                ChainDepth,
                OutStopReason,
                FailedExportIndex,
                PublicExportHash,
                RelativePath);
            return false;
        }

        if (IsVerboseSCMDiagnosticsEnabled())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX STOCK_UFUNCTION_NULL_SUPER_CANDIDATE | triggerPackage='%s' | depth=%d | function='%s' | functionPackage='%s' | linkerExport=%d | publicHash=0x%016llX | relative='%s' | superFunction='%s' | opcode=EX_LocalFinalFunction | operand=null | endParms=YES | proof=FAILED_EXPORT_PATH_HASH_EXACT"),
                *TriggerPackageName,
                ChainDepth,
                *Function->GetPathName(),
                *Function->GetOutermost()->GetName(),
                FailedExportIndex,
                static_cast<unsigned long long>(PublicExportHash),
                *RelativePath,
                *SuperFunction->GetPathName());
        }

        static_assert(
            sizeof(UPTRINT) == sizeof(UFunction*),
            "SquadCookedMount stock UFunction repair requires platform pointer-sized bytecode operands");
        UPTRINT ReplacementTarget = 0;
        FMemory::Memcpy(
            &ReplacementTarget,
            &SuperFunction,
            sizeof(ReplacementTarget));
        FMemory::Memcpy(
            Script.GetData() + PointerOffset,
            &ReplacementTarget,
            sizeof(ReplacementTarget));

        Function->CollectBytecodeAndPropertyReferencedObjects();
        OutSuperFunction = SuperFunction;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX STOCK_UFUNCTION_NULL_SUPER_REPAIR_APPLIED | triggerPackage='%s' | depth=%d | function='%s' | functionPackage='%s' | linkerExport=%d | publicHash=0x%016llX | relative='%s' | superFunction='%s' | opcode=EX_LocalFinalFunction | previousOperand=null | replacement=SuperStruct | referencedObjectsRebuilt=YES | mutation=EXACT_FAILED_EXPORT_PATH_HASH_ONLY"),
            *TriggerPackageName,
            ChainDepth,
            *Function->GetPathName(),
            *Function->GetOutermost()->GetName(),
            FailedExportIndex,
            static_cast<unsigned long long>(PublicExportHash),
            *RelativePath,
            *SuperFunction->GetPathName());
        return true;
    }

    static int32 RepairStockUFunctionNullSuperChain(
        UFunction* StartFunction,
        const FString& TriggerPackageName)
    {
        if (!IsInGameThread() || !StartFunction)
        {
            return 0;
        }

        constexpr int32 MaxRepairDepth = 32;
        int32 RepairCount = 0;
        TSet<UFunction*> Visited;
        UFunction* Function = StartFunction;
        FString StopReason;

        for (int32 Depth = 0; Function && Depth < MaxRepairDepth; ++Depth)
        {
            if (Visited.Contains(Function))
            {
                StopReason = TEXT("cycle_detected");
                break;
            }
            Visited.Add(Function);

            UFunction* NextSuperFunction = nullptr;
            if (!TryRepairStockUFunctionNullSuperCall(
                    Function,
                    TriggerPackageName,
                    Depth,
                    NextSuperFunction,
                    StopReason))
            {
                break;
            }

            ++RepairCount;
            Function = NextSuperFunction;
        }

        if (RepairCount > 0)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX STOCK_UFUNCTION_NULL_SUPER_CHAIN_APPLIED | triggerPackage='%s' | startFunction='%s' | repairs=%d | stopReason='%s' | maxDepth=%d"),
                *TriggerPackageName,
                *StartFunction->GetPathName(),
                RepairCount,
                StopReason.IsEmpty() ? TEXT("max_depth_or_end") : *StopReason,
                MaxRepairDepth);
        }

        return RepairCount;
    }

    int32 RepairStockUFunctionsForEndLoadedPackage(
        UPackage* Package)
    {
        if (!IsInGameThread() || !Package)
        {
            return 0;
        }

        const FPackageId PackageId =
            FPackageId::FromName(Package->GetFName());
        if (GSCMExternalPackageIds.Contains(PackageId))
        {
            return 0;
        }

        FLinkerLoad* Linker = Package->GetLinker();
        if (!Linker)
        {
            return 0;
        }

        const FString TriggerPackageName =
            FString::Printf(TEXT("EndLoad:%s"), *Package->GetName());
        int32 FailedExports = 0;
        int32 ExactLiveUFunctionCandidates = 0;
        int32 RepairCount = 0;
        TSet<UFunction*> AttemptedFunctions;

        for (int32 ExportIndex = 0;
             ExportIndex < Linker->ExportMap.Num();
             ++ExportIndex)
        {
            const FObjectExport& Export = Linker->ExportMap[ExportIndex];
            if (!Export.bExportLoadFailed)
            {
                continue;
            }
            ++FailedExports;

            FString ExportRelativePath;
            const uint64 ExportPublicHash =
                ComputeLinkerLoadExportHash(
                    Linker,
                    ExportIndex,
                    ExportRelativePath);
            if (ExportPublicHash == 0 || ExportRelativePath.IsEmpty())
            {
                continue;
            }

            int32 LiveMatches = 0;
            UFunction* Function =
                FindUniqueLiveUFunctionByExactPathHash(
                    Package,
                    ExportPublicHash,
                    ExportRelativePath,
                    LiveMatches);
            if (LiveMatches != 1 || !Function ||
                AttemptedFunctions.Contains(Function))
            {
                continue;
            }

            AttemptedFunctions.Add(Function);
            ++ExactLiveUFunctionCandidates;
            RepairCount +=
                RepairStockUFunctionNullSuperChain(
                    Function,
                    TriggerPackageName);
        }

        if (FailedExports > 0 && ExactLiveUFunctionCandidates > 0 &&
            (RepairCount > 0 || IsVerboseSCMDiagnosticsEnabled()))
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX STOCK_UFUNCTION_NULL_SUPER_ENDLOAD_SCAN | package='%s' | id=0x%016llX | failedExports=%d | exactLiveUFunctionCandidates=%d | repairs=%d | endLoadDelegate=YES"),
                *Package->GetName(),
                static_cast<unsigned long long>(PackageId.Value()),
                FailedExports,
                ExactLiveUFunctionCandidates,
                RepairCount);
        }

        return RepairCount;
    }
}
