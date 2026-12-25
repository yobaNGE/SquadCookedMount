#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    // ---------------------------------------------------------------------
    // v0.3.17v6.1: synthetic-export bridge ABI/link fix (no FObjectExport(UObject*) constructor dependency).
    // ---------------------------------------------------------------------
    class FSCMMaterialErrorCapture final : public FOutputDevice
    {
    public:
        struct FInvalidShaderMapRecord
        {
            FString ObjectPath;
            FString PackagePath;
            FString ClassPath;
            ELogVerbosity::Type Verbosity = ELogVerbosity::NoLogging;
        };

        virtual bool CanBeUsedOnAnyThread() const override { return true; }
        virtual bool CanBeUsedOnMultipleThreads() const override { return true; }

        virtual void Serialize(
            const TCHAR* V,
            ELogVerbosity::Type Verbosity,
            const FName& Category) override
        {
            if (!V ||
                Category != FName(TEXT("LogMaterial")) ||
                FCString::Stristr(V, TEXT("invalid ShaderMap")) == nullptr)
            {
                return;
            }

            static thread_local bool bInsideCapture = false;
            if (bInsideCapture)
            {
                return;
            }
            TGuardValue<bool> ReentryGuard(bInsideCapture, true);

            FUObjectSerializeContext* SerializeContext =
                FUObjectThreadContext::Get().GetSerializeContext();
            UObject* SerializedObject =
                SerializeContext ? SerializeContext->SerializedObject : nullptr;
            FLinkerLoad* SerializedLinker =
                SerializeContext ? SerializeContext->SerializedPackageLinker : nullptr;

            const FString ObjectPath =
                SerializedObject ? SerializedObject->GetPathName() : TEXT("<none>");
            const FString PackagePath =
                SerializedObject && SerializedObject->GetOutermost()
                    ? SerializedObject->GetOutermost()->GetName()
                    : (SerializedLinker && SerializedLinker->LinkerRoot
                        ? SerializedLinker->LinkerRoot->GetName()
                        : TEXT("<none>"));
            const FString ClassPath =
                SerializedObject ? SerializedObject->GetClass()->GetPathName() : TEXT("<none>");

            {
                FScopeLock Lock(&RecordsCriticalSection);
                FInvalidShaderMapRecord& Record = Records.AddDefaulted_GetRef();
                Record.ObjectPath = ObjectPath;
                Record.PackagePath = PackagePath;
                Record.ClassPath = ClassPath;
                Record.Verbosity = Verbosity;
            }

            // Capturing this context is functional cook-gate state, not
            // diagnostics. Keep the per-error line opt-in so normal cook logs
            // do not repeat every expected NullRHI ShaderMap diagnostic.
            if (IsVerboseSCMDiagnosticsEnabled())
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("SCM_DIAG MATERIAL_ERROR_CONTEXT | object='%s' | package='%s' | class='%s' | serializedExportIndex=%d | linker='%s' | original='%s'"),
                    *ObjectPath,
                    *PackagePath,
                    *ClassPath,
                    SerializeContext ? SerializeContext->SerializedExportIndex : INDEX_NONE,
                    SerializedLinker ? *SerializedLinker->GetDebugName() : TEXT("<none>"),
                    V);
            }
        }

        void SnapshotRecords(TArray<FInvalidShaderMapRecord>& OutRecords) const
        {
            FScopeLock Lock(&RecordsCriticalSection);
            OutRecords = Records;
        }

    private:
        mutable FCriticalSection RecordsCriticalSection;
        TArray<FInvalidShaderMapRecord> Records;
    };

    static TUniquePtr<FSCMMaterialErrorCapture> GSCMMaterialErrorCapture;
}

void FSquadCookedMountModule::StartTargetedDiagnostics()
{
#if WITH_EDITOR
    if (!DiagnosticSyncLoadPackageHandle.IsValid())
    {
        DiagnosticSyncLoadPackageHandle =
            FCoreDelegates::OnSyncLoadPackage.AddRaw(
                this,
                &FSquadCookedMountModule::OnDiagnosticSyncLoadPackage);
    }

    if (!DiagnosticAsyncLoadPackageHandle.IsValid())
    {
        DiagnosticAsyncLoadPackageHandle =
            FCoreDelegates::GetOnAsyncLoadPackage().AddRaw(
                this,
                &FSquadCookedMountModule::OnDiagnosticAsyncLoadPackage);
    }

    if (!DiagnosticEndLoadPackageHandle.IsValid())
    {
        DiagnosticEndLoadPackageHandle =
            FCoreUObjectDelegates::OnEndLoadPackage.AddRaw(
                this,
                &FSquadCookedMountModule::OnDiagnosticEndLoadPackage);
    }

    // Sync/async/end-load delegates above are behavior-critical: they prepare
    // the SuperStruct overlay and apply EndLoad fixups. The material capture is
    // also behavior-critical for -nullrhi cook: OnCookCommandletPostMain uses
    // its exact serialization context to remove only proven external cooked
    // Material invalid-ShaderMap errors. v6.8.5 accidentally made that capture
    // diagnostic-only, which disabled the gate in normal cook. Restore capture
    // for cook while keeping heavy per-error tracing strictly opt-in.
    const bool bNeedMaterialErrorCapture =
        bCookCommandletMode || SquadCookedMount::IsVerboseSCMDiagnosticsEnabled();
    if (bNeedMaterialErrorCapture && !SquadCookedMount::GSCMMaterialErrorCapture)
    {
        SquadCookedMount::GSCMMaterialErrorCapture =
            MakeUnique<SquadCookedMount::FSCMMaterialErrorCapture>();
        if (GLog)
        {
            GLog->AddOutputDevice(
                SquadCookedMount::GSCMMaterialErrorCapture.Get());
        }
    }

    if (SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_DIAG verbose tracing enabled by -SCMDiagnostics"));
    }
#endif
}

void FSquadCookedMountModule::StopTargetedDiagnostics()
{
#if WITH_EDITOR
    if (DiagnosticSyncLoadPackageHandle.IsValid())
    {
        FCoreDelegates::OnSyncLoadPackage.Remove(DiagnosticSyncLoadPackageHandle);
        DiagnosticSyncLoadPackageHandle.Reset();
    }

    if (DiagnosticAsyncLoadPackageHandle.IsValid())
    {
        FCoreDelegates::GetOnAsyncLoadPackage().Remove(
            DiagnosticAsyncLoadPackageHandle);
        DiagnosticAsyncLoadPackageHandle.Reset();
    }

    if (DiagnosticEndLoadPackageHandle.IsValid())
    {
        FCoreUObjectDelegates::OnEndLoadPackage.Remove(DiagnosticEndLoadPackageHandle);
        DiagnosticEndLoadPackageHandle.Reset();
    }

    if (SquadCookedMount::GSCMMaterialErrorCapture)
    {
        if (GLog)
        {
            GLog->RemoveOutputDevice(
                SquadCookedMount::GSCMMaterialErrorCapture.Get());
        }
        SquadCookedMount::GSCMMaterialErrorCapture.Reset();
    }

#endif
}
FSquadCookedMountModule::ECookRegistryPhaseResult
FSquadCookedMountModule::PrepareCookCommandletRegistryPhase()
{
    if (bCookRegistryPhaseReady)
    {
        return ECookRegistryPhaseResult::Ready;
    }

    FAssetRegistryState ExternalState;
    if (!CollectCookedModAssetRegistriesPassive(ExternalState))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK passive registry phase: no cooked external AssetRegistry could be read directly from CookedMods PAKs."));
        return ECookRegistryPhaseResult::Failed;
    }

    FString BasedOnReleaseVersion;
    FParse::Value(FCommandLine::Get(), TEXT("BasedOnReleaseVersion="), BasedOnReleaseVersion);
    if (!BasedOnReleaseVersion.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK passive registry phase: BasedOnReleaseVersion='%s' | externalPackages=%d"),
            *BasedOnReleaseVersion,
            ExternalState.GetNumPackages());
    }

    FString DlcName;
    if (!FParse::Value(FCommandLine::Get(), TEXT("DLCName="), DlcName) || DlcName.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK passive registry phase: -DLCName is missing; cannot build the targeted dependency gate."));
        return ECookRegistryPhaseResult::Failed;
    }

    DlcName.TrimStartAndEndInline();
    CookDlcLongRoot = FString::Printf(TEXT("/%s/"), *DlcName);

    const ECookTargetSeedResult SeedResult =
        PrepareCookTargetedDependencySeeds(ExternalState);

    if (SeedResult == ECookTargetSeedResult::Pending)
    {
        return ECookRegistryPhaseResult::Pending;
    }

    if (SeedResult == ECookTargetSeedResult::Failed)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK passive registry phase: failed to derive targeted external seeds/dependency trigger graph."));
        return ECookRegistryPhaseResult::Failed;
    }

    if (SeedResult == ECookTargetSeedResult::NoExternalDependencies)
    {
        // A DLC is allowed to have no dependency on any cooked external mod.
        // In that case there is nothing for the PackageStore bridge to expose,
        // so do not create a synthetic based-on-release registry and do not arm
        // the first-sync-load activation gate. Normal cooker behavior remains
        // completely untouched for this DLC.
        bCookExternalBridgeRequired = false;
        CookExternalLongRoots.Reset();
        bCookRegistryPhaseReady = true;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK passive registry phase READY | dlcRoot='%s' | externalBridge=NOT_REQUIRED | reason=NO_EXTERNAL_DEPENDENCIES | retailZen=NO"),
            *CookDlcLongRoot);
        return ECookRegistryPhaseResult::Ready;
    }

    bCookExternalBridgeRequired = true;

    // Only after a real current-DLC -> external cooked dependency has been
    // proven do we create the temporary based-on-release registry. This keeps
    // unrelated DLC cooks side-effect free with respect to external content.
    if (!bSyntheticBasedOnReleaseReady && !PrepareSyntheticBasedOnRelease(ExternalState))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK passive registry phase: failed to prepare synthetic based-on-release registry before cooker session setup."));
        return ECookRegistryPhaseResult::Failed;
    }

    bCookRegistryPhaseReady = true;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK passive registry phase READY | dlcRoot='%s' | externalBridge=REQUIRED | retailZen=NO | external activation still deferred"),
        *CookDlcLongRoot);
    return ECookRegistryPhaseResult::Ready;
}


FSquadCookedMountModule::ECookTargetSeedResult
FSquadCookedMountModule::PrepareCookTargetedDependencySeeds(
    const FAssetRegistryState& ExternalState)
{
    CookExternalLongRoots.Reset();
    CookTargetExternalSeedPackageIds.Reset();
    CookEarlyTriggerPackageNames.Reset();

    if (CookDlcLongRoot.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK targeted seeds: DLC root is empty."));
        return ECookTargetSeedResult::Failed;
    }

    TSet<FName> ExternalPackageNames;
    ExternalState.EnumerateAllAssets(
        [this, &ExternalPackageNames](const FAssetData& AssetData)
        {
            if (AssetData.PackageName.IsNone())
            {
                return;
            }

            ExternalPackageNames.Add(AssetData.PackageName);

            const FString PackageName = AssetData.PackageName.ToString();
            if (!PackageName.StartsWith(TEXT("/")))
            {
                return;
            }

            const int32 SecondSlash = PackageName.Find(
                TEXT("/"),
                ESearchCase::CaseSensitive,
                ESearchDir::FromStart,
                1);
            if (SecondSlash == INDEX_NONE)
            {
                return;
            }

            const FString Root = PackageName.Left(SecondSlash + 1);
            if (Root.Equals(TEXT("/Game/"), ESearchCase::IgnoreCase) ||
                Root.Equals(TEXT("/Engine/"), ESearchCase::IgnoreCase) ||
                Root.Equals(TEXT("/Script/"), ESearchCase::IgnoreCase) ||
                Root.Equals(CookDlcLongRoot, ESearchCase::IgnoreCase))
            {
                return;
            }

            CookExternalLongRoots.Add(Root);
        });

    if (ExternalPackageNames.IsEmpty() || CookExternalLongRoots.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK targeted seeds: external registry has no discoverable cooked package root."));
        return ECookTargetSeedResult::Failed;
    }

    FAssetRegistryModule& AssetRegistryModule =
        FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
    IAssetRegistry& Registry = AssetRegistryModule.Get();

    FARFilter DlcFilter;
    FString DlcPath = CookDlcLongRoot;
    DlcPath.RemoveFromEnd(TEXT("/"));
    DlcFilter.PackagePaths.Add(FName(*DlcPath));
    DlcFilter.bRecursivePaths = true;

    TArray<FName> DlcPackages;
    TSet<FName> SeenDlcPackages;
    Registry.EnumerateAssets(
        DlcFilter,
        [&DlcPackages, &SeenDlcPackages](const FAssetData& AssetData)
        {
            if (!AssetData.PackageName.IsNone() && !SeenDlcPackages.Contains(AssetData.PackageName))
            {
                SeenDlcPackages.Add(AssetData.PackageName);
                DlcPackages.Add(AssetData.PackageName);
            }
            return true;
        });

    if (DlcPackages.IsEmpty())
    {
        // During PostEngineInit / early commandlet startup the live registry can
        // still be scanning the DLC. Do not conclude that the DLC has no
        // external references until that scan is complete.
        if (Registry.IsLoadingAssets())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK targeted seeds PENDING | live AssetRegistry still loading; DLC root '%s' has no packages yet."),
                *CookDlcLongRoot);
            return ECookTargetSeedResult::Pending;
        }

        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK targeted seeds: live AssetRegistry has no packages under DLC root '%s'."),
            *CookDlcLongRoot);
        return ECookTargetSeedResult::Failed;
    }

    TArray<FName> DlcWorkList = DlcPackages;
    TSet<FName> VisitedDlc;

    for (int32 WorkIndex = 0; WorkIndex < DlcWorkList.Num(); ++WorkIndex)
    {
        const FName PackageName = DlcWorkList[WorkIndex];
        if (PackageName.IsNone() || VisitedDlc.Contains(PackageName))
        {
            continue;
        }
        VisitedDlc.Add(PackageName);

        TArray<FName> Dependencies;
        Registry.GetDependencies(
            PackageName,
            Dependencies,
            UE::AssetRegistry::EDependencyCategory::Package);

        for (const FName Dependency : Dependencies)
        {
            if (Dependency.IsNone())
            {
                continue;
            }

            const FString DependencyText = Dependency.ToString();
            if (DependencyText.StartsWith(CookDlcLongRoot, ESearchCase::IgnoreCase))
            {
                if (!VisitedDlc.Contains(Dependency))
                {
                    DlcWorkList.Add(Dependency);
                }
                continue;
            }

            if (ExternalPackageNames.Contains(Dependency))
            {
                const FPackageId PackageId = FPackageId::FromName(Dependency);
                if (PackageId.IsValid() && !CookTargetExternalSeedPackageIds.Contains(PackageId))
                {
                    CookTargetExternalSeedPackageIds.Add(PackageId);
                }
            }
        }
    }

    if (CookTargetExternalSeedPackageIds.IsEmpty())
    {
        // Zero external seeds is a normal DLC configuration. While the registry
        // is still loading it is only provisional, so retry behind the existing
        // AssetManager completion barrier. Once loading is complete, this is a
        // definitive no-op: this DLC has no dependency into the discovered
        // external cooked package set and the bridge must stay completely off.
        if (Registry.IsLoadingAssets())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK targeted seeds PENDING | DLC '%s' currently has no external dependency while AssetRegistry is still loading."),
                *CookDlcLongRoot);
            return ECookTargetSeedResult::Pending;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK targeted seeds NONE | DLC '%s' has no AssetRegistry package dependency into discovered external cooked roots; bridge is not required."),
            *CookDlcLongRoot);
        return ECookTargetSeedResult::NoExternalDependencies;
    }

    // AssetRegistry.bin from a runtime/cooked mod is not guaranteed to carry
    // package dependency edges. Once the current DLC has identified direct
    // external seed packages, build their transitive activation closure from
    // IoStore ContainerHeader ImportedPackages instead; those are the exact
    // package IDs consumed by the Zen loader.
    if (!BuildCookEarlyTriggerFromIoStoreMetadata(ExternalState))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK targeted seeds: failed to build IoStore metadata trigger closure."));
        return ECookTargetSeedResult::Failed;
    }

    FString RootList;
    for (const FString& Root : CookExternalLongRoots)
    {
        if (!RootList.IsEmpty())
        {
            RootList += TEXT(",");
        }
        RootList += Root;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK targeted seeds READY | dlcPackages=%d | externalRoots=[%s] | externalSeeds=%d | earlyTriggerPackages=%d"),
        DlcPackages.Num(),
        *RootList,
        CookTargetExternalSeedPackageIds.Num(),
        CookEarlyTriggerPackageNames.Num());

    return ECookTargetSeedResult::HasExternalDependencies;
}


void FSquadCookedMountModule::OnCookCommandletPreMain()
{
    if (!bCookCommandletMode || bCookBridgeReady)
    {
        return;
    }

    bool bAssetRegistryStillLoading = false;
    if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")))
    {
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
        bAssetRegistryStillLoading = AssetRegistryModule.Get().IsLoadingAssets();
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge: OnCommandletPreMain reached | AssetRegistryLoading=%s | evaluating targeted external dependency gate."),
        bAssetRegistryStillLoading ? TEXT("YES") : TEXT("NO"));

    const ECookRegistryPhaseResult RegistryPhaseResult =
        PrepareCookCommandletRegistryPhase();

    if (RegistryPhaseResult == ECookRegistryPhaseResult::Pending)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: OnCommandletPreMain passive metadata is still pending; AssetManager completion will make the final dependency decision."));
    }
    else if (RegistryPhaseResult == ECookRegistryPhaseResult::Failed)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: OnCommandletPreMain passive metadata retry failed; AssetManager barrier will retry metadata at completion."));
    }
    else if (!bCookExternalBridgeRequired)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge NOT_REQUIRED | current DLC has no external cooked dependencies; AssetManager activation barrier and selective Zen gate are skipped."));
        return;
    }

    if (!bCookAssetManagerCompletionHookRegistered)
    {
        bCookAssetManagerCompletionHookRegistered = true;
        UAssetManager::CallOrRegister_OnCompletedInitialScan(
            FSimpleMulticastDelegate::FDelegate::CreateRaw(
                this,
                &FSquadCookedMountModule::OnCookAssetManagerInitialScanCompleted));

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: AssetManager completed-initial-scan barrier registered."));
    }
}

void FSquadCookedMountModule::OnCookCommandletPostMain()
{
#if WITH_EDITOR
    if (!bCookCommandletMode ||
        !FParse::Param(FCommandLine::Get(), TEXT("nullrhi")) ||
        FApp::CanEverRender() ||
        !GWarn)
    {
        return;
    }

    // UE 5.7 intentionally disables FShaderCodeLibrary when
    // FApp::CanEverRender()==false (the normal -nullrhi cook path). Loading an
    // already-cooked external UMaterial in that process can therefore emit
    // "invalid ShaderMap" even though the package's shader library is valid in
    // the real rendering editor/game. The source DLC is not being asked to
    // recook that external shader map; the object is loaded only as a cooked
    // dependency. Do not let those NullRHI-only diagnostics turn a successful
    // cook into ExitCode=1.
    //
    // This is deliberately fail-closed. We remove history entries only when:
    //   * the command line explicitly contains -nullrhi;
    //   * every invalid-ShaderMap Error captured in this commandlet has an
    //     exact UObject serialization context;
    //   * every such object is a /Script/Engine.Material or
    //     /Script/Engine.MaterialInstanceConstant under one of the external
    //     cooked roots discovered by this plugin; and
    //   * the number of matching GWarn error-history entries is exactly the
    //     number captured. Any ambiguity leaves GWarn untouched.
    if (!SquadCookedMount::GSCMMaterialErrorCapture)
    {
        return;
    }

    TArray<SquadCookedMount::FSCMMaterialErrorCapture::FInvalidShaderMapRecord> Records;
    SquadCookedMount::GSCMMaterialErrorCapture->SnapshotRecords(Records);

    // ShaderMap diagnostics can be emitted while serializing either an actual
    // UMaterial or a cooked UMaterialInstanceConstant. Keep the eligible class
    // list exact: this gate must never become a generic material-error bypass.
    auto IsExactCookedMaterialClass = [](const FString& ClassPath)
    {
        return ClassPath.Equals(TEXT("/Script/Engine.Material"), ESearchCase::CaseSensitive) ||
            ClassPath.Equals(TEXT("/Script/Engine.MaterialInstanceConstant"), ESearchCase::CaseSensitive);
    };

    int32 CapturedErrorCount = 0;
    int32 ExternalMaterialErrorCount = 0;
    TSet<FString> ExternalMaterialPackages;

    for (const SquadCookedMount::FSCMMaterialErrorCapture::FInvalidShaderMapRecord& Record : Records)
    {
        if (Record.Verbosity != ELogVerbosity::Error)
        {
            continue;
        }

        ++CapturedErrorCount;

        bool bExternalRoot = false;
        for (const FString& Root : CookExternalLongRoots)
        {
            if (!Root.IsEmpty() &&
                Record.PackagePath.StartsWith(Root, ESearchCase::IgnoreCase))
            {
                bExternalRoot = true;
                break;
            }
        }

        const bool bExactMaterialClass = IsExactCookedMaterialClass(Record.ClassPath);

        if (bExternalRoot && bExactMaterialClass &&
            !Record.ObjectPath.Equals(TEXT("<none>"), ESearchCase::CaseSensitive))
        {
            ++ExternalMaterialErrorCount;
            ExternalMaterialPackages.Add(Record.PackagePath);
        }
    }

    if (CapturedErrorCount == 0)
    {
        if (SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX MATERIAL_NULLRHI_GATE | no invalid-ShaderMap Error records captured; GWarn unchanged."));
        }
        return;
    }

    if (CookExternalLongRoots.IsEmpty() ||
        ExternalMaterialErrorCount != CapturedErrorCount)
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX MATERIAL_NULLRHI_GATE FAIL_CLOSED | captured=%d | exactExternalMaterials=%d | externalRoots=%d | GWarn unchanged."),
            CapturedErrorCount,
            ExternalMaterialErrorCount,
            CookExternalLongRoots.Num());
        int32 ReportedUnmatched = 0;
        for (const auto& Record : Records)
        {
            if (Record.Verbosity != ELogVerbosity::Error)
            {
                continue;
            }
            bool bInExternalRoot = false;
            for (const FString& Root : CookExternalLongRoots)
            {
                bInExternalRoot |= !Root.IsEmpty() &&
                    Record.PackagePath.StartsWith(Root, ESearchCase::IgnoreCase);
            }
            if (bInExternalRoot &&
                IsExactCookedMaterialClass(Record.ClassPath) &&
                Record.ObjectPath != TEXT("<none>"))
            {
                continue;
            }
            if (ReportedUnmatched++ < 16)
            {
                UE_LOG(LogSquadCookedMount, Warning,
                    TEXT("SCM_FIX MATERIAL_UNMATCHED | object='%s' | package='%s' | class='%s' | verbosity=%d | mutation=NO"),
                    *Record.ObjectPath, *Record.PackagePath, *Record.ClassPath,
                    static_cast<int32>(Record.Verbosity));
            }
        }
        return;
    }

    TArray<FString> Errors;
    TArray<FString> Warnings;
    GWarn->GetErrors(Errors);
    GWarn->GetWarnings(Warnings);

    auto IsInvalidShaderMapHistoryLine = [](const FString& Line)
    {
        return Line.Contains(TEXT("invalid ShaderMap"), ESearchCase::IgnoreCase) &&
               Line.Contains(TEXT("LogMaterial"), ESearchCase::IgnoreCase);
    };

    int32 MatchingHistoryErrors = 0;
    for (const FString& Error : Errors)
    {
        if (IsInvalidShaderMapHistoryLine(Error))
        {
            ++MatchingHistoryErrors;
        }
    }

    if (MatchingHistoryErrors != CapturedErrorCount)
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX MATERIAL_NULLRHI_GATE FAIL_CLOSED | captured=%d | GWarnInvalidShaderMapErrors=%d | totalErrors=%d | GWarn unchanged."),
            CapturedErrorCount,
            MatchingHistoryErrors,
            Errors.Num());
        return;
    }

    // Rebuild FFeedbackContext history with all original warnings and every
    // non-target error. FEngineLoop checks GWarn->GetNumErrors() only after
    // OnCommandletPostMain, so this removes exactly the NullRHI-only external
    // material diagnostics from the exit-code decision while preserving every
    // unrelated error as an Error.
    const bool bOldTreatWarningsAsErrors = GWarn->TreatWarningsAsErrors;
    const bool bOldTreatErrorsAsWarnings = GWarn->TreatErrorsAsWarnings;
    GWarn->TreatWarningsAsErrors = false;
    GWarn->TreatErrorsAsWarnings = false;

    GWarn->ClearWarningsAndErrors();

    for (const FString& Warning : Warnings)
    {
        GWarn->Serialize(*Warning, ELogVerbosity::Warning, NAME_None);
    }

    int32 RemovedErrors = 0;
    for (const FString& Error : Errors)
    {
        if (IsInvalidShaderMapHistoryLine(Error))
        {
            ++RemovedErrors;
            continue;
        }

        GWarn->Serialize(*Error, ELogVerbosity::Error, NAME_None);
    }

    GWarn->TreatWarningsAsErrors = bOldTreatWarningsAsErrors;
    GWarn->TreatErrorsAsWarnings = bOldTreatErrorsAsWarnings;

    FString PackageList;
    for (const FString& Package : ExternalMaterialPackages)
    {
        if (!PackageList.IsEmpty())
        {
            PackageList += TEXT(",");
        }
        PackageList += Package;
    }

    if (SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX MATERIAL_NULLRHI_GATE APPLIED | removedErrors=%d | externalMaterialPackages=%d | remainingErrors=%d | warningsPreserved=%d | packages=[%s]"),
            RemovedErrors,
            ExternalMaterialPackages.Num(),
            GWarn->GetNumErrors(),
            GWarn->GetNumWarnings(),
            *PackageList);
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX MATERIAL_NULLRHI_GATE APPLIED | removedErrors=%d | externalMaterialPackages=%d | remainingErrors=%d"),
            RemovedErrors,
            ExternalMaterialPackages.Num(),
            GWarn->GetNumErrors());
    }
#endif
}

void FSquadCookedMountModule::OnCookAssetManagerInitialScanCompleted()
{
    if (!bCookCommandletMode || bCookBridgeReady)
    {
        return;
    }

    bCookAssetManagerInitialScanCompleted = true;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge: AssetManager initial scan COMPLETE | arCallback=%s | bridgeReady=%s | evaluating whether selective Zen activation is required."),
        bCookInitialAssetRegistryCallbackReached ? TEXT("YES") : TEXT("NO"),
        bCookBridgeReady ? TEXT("YES") : TEXT("NO"));

    const ECookRegistryPhaseResult RegistryPhaseResult =
        PrepareCookCommandletRegistryPhase();

    if (RegistryPhaseResult == ECookRegistryPhaseResult::Pending)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: dependency decision is still pending after AssetManager initial scan completion; first-load gate not armed."));
        return;
    }

    if (RegistryPhaseResult == ECookRegistryPhaseResult::Failed)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: passive registry/IoStore metadata unavailable at AssetManager completion; first-load gate not armed."));
        return;
    }

    if (!bCookExternalBridgeRequired)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge NOT_REQUIRED | AssetManager initial scan complete and current DLC has no external cooked dependencies; no PackageStore/IoStore mutation will be performed."));
        return;
    }

    ArmCookBridgeOnPostAssetManagerSyncLoad();
}

void FSquadCookedMountModule::ArmCookBridgeOnPostAssetManagerSyncLoad()
{
    if (!bCookCommandletMode || !bCookRegistryPhaseReady || !bCookExternalBridgeRequired ||
        bCookBridgeReady || !bCookAssetManagerInitialScanCompleted ||
        bCookBridgeFailedTerminal || CookSyncLoadPackageHandle.IsValid())
    {
        return;
    }

    CookSyncLoadPackageHandle =
        FCoreDelegates::OnSyncLoadPackage.AddRaw(
            this,
            &FSquadCookedMountModule::OnCookSyncLoadPackage);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge: armed one-shot FIRST sync-load gate after AssetManager initial-scan completion; next non-script LoadPackage will activate selective Zen before loader selection."));
}

void FSquadCookedMountModule::OnCookSyncLoadPackage(const FString& PackageName)
{
    if (!bCookCommandletMode || !bCookExternalBridgeRequired || bCookBridgeReady ||
        bCookBridgeFailedTerminal || bCookBridgeActivationInProgress ||
        !bCookAssetManagerInitialScanCompleted ||
        CookDlcLongRoot.IsEmpty())
    {
        return;
    }

    FString LongPackageName = PackageName;
    if (!LongPackageName.StartsWith(TEXT("/")))
    {
        FString ConvertedLongName;
        if (FPackageName::TryConvertFilenameToLongPackageName(PackageName, ConvertedLongName))
        {
            LongPackageName = MoveTemp(ConvertedLongName);
        }
    }

    // Script package traffic does not represent a cooker content load and does
    // not benefit from the PackageStore bridge. The first real content package
    // after the AssetManager barrier is the activation point, regardless of
    // whether it belongs to the external closure. This avoids v0.3.17l waiting
    // until the first DLC package after the cooker has already loaded base data.
    if (LongPackageName.StartsWith(TEXT("/Script/"), ESearchCase::IgnoreCase))
    {
        return;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge: FIRST post-AssetManager sync-load gate fired for '%s'; activating selective Zen BEFORE this LoadPackage continues."),
        *LongPackageName);

    bCookBridgeActivationInProgress = true;
    const bool bActivated = SetupCookCommandletBridge();
    bCookBridgeActivationInProgress = false;

    if (bActivated)
    {
        if (CookSyncLoadPackageHandle.IsValid())
        {
            FCoreDelegates::OnSyncLoadPackage.Remove(CookSyncLoadPackageHandle);
            CookSyncLoadPackageHandle.Reset();
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: POST-ASSETMANAGER activation READY; selective Zen is active before '%s' loader selection."),
            *LongPackageName);
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: activation FAILED_TERMINAL at '%s'; no retry will be attempted."),
            *LongPackageName);
        bCookBridgeFailedTerminal = true;
        if (CookSyncLoadPackageHandle.IsValid())
        {
            FCoreDelegates::OnSyncLoadPackage.Remove(CookSyncLoadPackageHandle);
            CookSyncLoadPackageHandle.Reset();
        }
    }
}
namespace
{
    static FAssetRegistrySerializationOptions MakeCookBridgeRegistryOptions()
    {
        FAssetRegistrySerializationOptions Options(
            UE::AssetRegistry::ESerializationTarget::ForDevelopment);
        Options.bSerializeAssetRegistry = true;
        Options.bSerializeDependencies = true;
        Options.bSerializeSearchableNameDependencies = true;
        Options.bSerializeManageDependencies = true;
        Options.bSerializePackageData = true;
        Options.bKeepDevelopmentAssetRegistryTags = true;
        Options.DisableFilters();
        return Options;
    }

    // CookCommandlet copies its command line into a private Params/Switches list
    // before PostEngineInit modules start. Appending -CookAgainstFixedBase to the
    // global FCommandLine here therefore cannot change ECookByTheBookOptions.
    //
    // UE 5.7's based-on-release ingestion has a narrower equivalent escape
    // hatch: when source verification is enabled, PKG_CookGenerated entries are
    // still accepted and receive a synthetic normalized filename without
    // requiring an uncooked package to exist. FConstructPackageData later keeps
    // only PackageName + NormalizedFileName, so this marker is confined to the
    // temporary release registry and is not propagated as cooker package state.
    static int32 MarkSyntheticRegistryAsFixedBaseSurrogate(
        FAssetRegistryState& State)
    {
        const bool bReevaluateUncooked =
            FParse::Param(
                FCommandLine::Get(),
                TEXT("DlcReevaluateUncookedAssets"));

        // EnumerateAllMutableAssets is private in UE 5.7. Use only the public
        // FAssetRegistryState API: copy the affected FAssetData records during
        // const enumeration, then replace them through UpdateAssetData.
        TArray<FAssetData> UpdatedAssets;
        TSet<FName> ChangedPackages;
        State.EnumerateAllAssets(
            [&UpdatedAssets, &ChangedPackages, bReevaluateUncooked](
                const FAssetData& AssetData)
            {
                // Match native DLC reevaluation semantics: zero-flag entries are
                // deliberately omitted by the cooker when this switch is set.
                if (bReevaluateUncooked && AssetData.PackageFlags == 0)
                {
                    return;
                }

                if ((AssetData.PackageFlags & PKG_CookGenerated) == 0)
                {
                    FAssetData Updated = AssetData;
                    Updated.PackageFlags |= PKG_CookGenerated;
                    ChangedPackages.Add(Updated.PackageName);
                    UpdatedAssets.Add(MoveTemp(Updated));
                }
            });

        for (FAssetData& Updated : UpdatedAssets)
        {
            State.UpdateAssetData(MoveTemp(Updated), false);
        }

        return ChangedPackages.Num();
    }

    static bool LoadRegistryFileForCookBridge(
        const FString& Filename,
        FAssetRegistryState& OutState)
    {
        TUniquePtr<FArchive> Reader(IFileManager::Get().CreateFileReader(*Filename));
        if (!Reader)
        {
            return false;
        }

        FAssetRegistryLoadOptions LoadOptions;
        FAssetRegistryVersion::Type Version = FAssetRegistryVersion::LatestVersion;
        if (!OutState.Load(*Reader, LoadOptions, &Version))
        {
            return false;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: loaded registry '%s' | assets=%d | packages=%d | version=%d"),
            *Filename,
            OutState.GetNumAssets(),
            OutState.GetNumPackages(),
            static_cast<int32>(Version));
        return true;
    }

    static bool SaveRegistryFileForCookBridge(
        const FString& Filename,
        FAssetRegistryState& State)
    {
        const FString Directory = FPaths::GetPath(Filename);
        IFileManager::Get().MakeDirectory(*Directory, true);

        FAssetRegistrySerializationOptions Options = MakeCookBridgeRegistryOptions();
        FBufferArchive Writer;
        if (!State.Save(Writer, Options))
        {
            return false;
        }

        return FFileHelper::SaveArrayToFile(Writer, *Filename);
    }

    static const TCHAR* PackageStoreStatusToString(EPackageStoreEntryStatus Status)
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

    static const TCHAR* PackageLoaderToString(EPackageLoader Loader)
    {
        switch (Loader)
        {
        case EPackageLoader::Unknown: return TEXT("Unknown");
        case EPackageLoader::LinkerLoad: return TEXT("LinkerLoad");
        case EPackageLoader::Zen: return TEXT("Zen");
        default: return TEXT("Mixed/Unknown");
        }
    }
}

bool FSquadCookedMountModule::SetupCookCommandletBridge()
{
    if (bCookBridgeReady)
    {
        return true;
    }

    const FString ActiveBefore =
        FPlatformFileManager::Get().GetPlatformFile().GetName();

    int32 PreloadedTargetPackages = 0;
    int32 PreloadedTargetWithLinker = 0;
    int32 LoggedPreloadedLinkers = 0;
    for (const FName TargetPackageName : CookEarlyTriggerPackageNames)
    {
        if (UPackage* ExistingPackage = FindPackage(nullptr, *TargetPackageName.ToString()))
        {
            ++PreloadedTargetPackages;
            if (ExistingPackage->GetLinker())
            {
                ++PreloadedTargetWithLinker;
                if (LoggedPreloadedLinkers < 32)
                {
                    ++LoggedPreloadedLinkers;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("COOK targeted preloaded LinkerLoad package | package='%s'"),
                        *TargetPackageName.ToString());
                }
            }
        }
    }
    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK targeted pre-activation state | triggerPackages=%d | alreadyLoaded=%d | withLinkerLoad=%d"),
        CookEarlyTriggerPackageNames.Num(),
        PreloadedTargetPackages,
        PreloadedTargetWithLinker);

    if (!PreparePakPlatformFileEarly())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: failed to prepare non-active Pak/IoStore backend."));
        return false;
    }

    // Shader libraries must be ready before any cooked package becomes visible.
    // This is the same invariant used by the interactive editor path; cooked
    // materials can deserialize during CookCommandlet dependency loading too.
    if (!PrepareCookShaderLibraries())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: shader-first gate failed; refusing to expose cooked packages with unresolved shader maps."));
        return false;
    }

    // Primary cook activation is reached from the first synchronous content
    // load after UAssetManager reports its initial scan complete. This keeps
    // PackageStore mutation out of both AssetRegistry and SquadAssetManager
    // startup while still running before that package chooses Linker/Zen. Mount only the
    // external cooked mod here; retail containers stay unmounted while their
    // metadata is reconstructed directly from .utoc headers.
    MountAllCookedMods(/*bPostProcess=*/false);

    FAssetRegistryState ExternalState;
    const bool bHaveExternalRegistry =
        CollectCookedModAssetRegistries(ExternalState);

    if (!bHaveExternalRegistry)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: no cooked external AssetRegistry was found after external IoStore mount; selective dependency closure cannot be built."));
        return false;
    }

    // Discover the matching retail install but do not expose all of it through
    // FIoDispatcher/FFilePackageStoreBackend. BuildAndMountCookSelectiveZenBackend
    // will read ContainerHeaders directly and mount only retail paks that own a
    // package in the final dependency closure.
    if (!DiscoverBaseGameContainersForCook())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: retail Squad IoStore could not be discovered. Configure [SquadCookedMount] BaseGamePaksDir if auto-detection is not correct."));
        return false;
    }

    FString BasedOnReleaseVersion;
    FParse::Value(
        FCommandLine::Get(),
        TEXT("BasedOnReleaseVersion="),
        BasedOnReleaseVersion);

    const bool bNativeCookAgainstFixedBase =
        SquadCookedMount::IsCookAgainstFixedBaseEffective();

    if (!BasedOnReleaseVersion.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: BasedOnReleaseVersion='%s' | native CookAgainstFixedBase=%s"),
            *BasedOnReleaseVersion,
            bNativeCookAgainstFixedBase ? TEXT("YES (command line)") : TEXT("NO (synthetic registry surrogate will be used)"));
    }

    // Prepare every reversible cook-side artifact first. FPackageStore has
    // no public Unmount API, so the selective Zen backend is deliberately
    // the final state-changing step.
    if (!bSyntheticBasedOnReleaseReady && !PrepareSyntheticBasedOnRelease(ExternalState))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: failed to prepare the synthetic based-on-release registry."));
        return false;
    }

    if (!BuildAndMountCookSelectiveZenBackend(ExternalState))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: failed to build the plugin-only selective Zen PackageStore backend."));
        return false;
    }

    DiagnoseCookPackageStore(ExternalState);

    const FString ActiveAfter =
        FPlatformFileManager::Get().GetPlatformFile().GetName();

    bCookBridgeReady = true;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge READY | activePlatform before='%s' after='%s' | PakFileActive=%s | mountedPaks=%d | externalPackages=%d"),
        *ActiveBefore,
        *ActiveAfter,
        bPakPlatformFileActive ? TEXT("YES") : TEXT("NO"),
        MountedPakPaths.Num(),
        bHaveExternalRegistry ? ExternalState.GetNumPackages() : 0);

    return true;
}

bool FSquadCookedMountModule::CollectCookedModAssetRegistries(
    FAssetRegistryState& OutCombinedState)
{
    if (!PakPlatformFile)
    {
        return false;
    }

    FAssetRegistrySerializationOptions MergeOptions =
        MakeCookBridgeRegistryOptions();

    bool bAny = false;
    TSet<FString> LoadedRegistryCandidates;

    for (const FString& PakPath : MountedPakPaths)
    {
        IPlatformFile* ValidationPlatform =
            PreviousTopmostPlatformFile
            ? PreviousTopmostPlatformFile
            : &FPlatformFileManager::Get().GetPlatformPhysical();

        TRefCountPtr<FPakFile> PakFile =
            new FPakFile(ValidationPlatform, *PakPath, false, true);
        if (!PakFile.IsValid() || !PakFile->IsValid())
        {
            continue;
        }

        SquadCookedMount::FFindAssetRegistryVisitor Visitor;
        PakFile->PakVisitPrunedFilenames(Visitor);

        TArray<FString> Candidates;
        for (const FString& Match : Visitor.Matches)
        {
            SquadCookedMount::AddUniqueCandidate(Candidates, Match);
            if (FPaths::IsRelative(Match))
            {
                SquadCookedMount::AddUniqueCandidate(
                    Candidates,
                    FPaths::Combine(PakFile->GetMountPoint(), Match));
            }
        }

        const FString PakDir = FPaths::GetPath(PakPath);
        SquadCookedMount::AddUniqueCandidate(
            Candidates,
            FPaths::Combine(PakDir, TEXT("DevelopmentAssetRegistry.bin")));
        SquadCookedMount::AddUniqueCandidate(
            Candidates,
            FPaths::Combine(PakDir, TEXT("AssetRegistry.bin")));

        for (const FString& Candidate : Candidates)
        {
            const FString NormalizedCandidate =
                SquadCookedMount::NormalizeFilename(Candidate);
            if (LoadedRegistryCandidates.Contains(NormalizedCandidate))
            {
                continue;
            }

            TArray<uint8> Bytes;
            if (!ReadFileThroughPak(Candidate, Bytes))
            {
                continue;
            }

            FMemoryReader Reader(Bytes, true);
            FAssetRegistryState ModState;
            FAssetRegistryLoadOptions LoadOptions;
            FAssetRegistryVersion::Type Version =
                FAssetRegistryVersion::LatestVersion;

            if (!ModState.Load(Reader, LoadOptions, &Version))
            {
                continue;
            }

            if (!bAny)
            {
                OutCombinedState.InitializeFromExisting(
                    ModState,
                    MergeOptions,
                    FAssetRegistryState::EInitializationMode::Rebuild);
                bAny = true;
            }
            else
            {
                OutCombinedState.InitializeFromExisting(
                    ModState,
                    MergeOptions,
                    FAssetRegistryState::EInitializationMode::Append);
            }

            LoadedRegistryCandidates.Add(NormalizedCandidate);

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK base bridge: collected external registry '%s' | assets=%d | packages=%d | version=%d"),
                *Candidate,
                ModState.GetNumAssets(),
                ModState.GetNumPackages(),
                static_cast<int32>(Version));

            // One registry per logical mod pak is enough. Companion chunks
            // normally contain no UFS registry file.
            break;
        }
    }

    return bAny;
}

bool FSquadCookedMountModule::CollectCookedModAssetRegistriesPassive(
    FAssetRegistryState& OutCombinedState)
{
    const FString ModsDir =
        FPaths::Combine(FPaths::ProjectDir(), SquadCookedMount::CookedModsFolderName);

    TArray<FString> AllPakFiles;
    IFileManager::Get().FindFilesRecursive(
        AllPakFiles,
        *ModsDir,
        TEXT("*.pak"),
        true,
        false,
        false);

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

    FPlatformFileManager& PlatformFileManager = FPlatformFileManager::Get();
    IPlatformFile& ActivePlatformFile = PlatformFileManager.GetPlatformFile();

    // Read the pak as a standalone FPakFile. If a PakFile wrapper is already
    // active, use its lower level to avoid recursively opening the .pak through
    // itself. No FPakPlatformFile instance is initialized or mounted here.
    IPlatformFile* PakReadLowerLevel = &ActivePlatformFile;
    if (FCString::Stricmp(
            ActivePlatformFile.GetName(),
            FPakPlatformFile::GetTypeName()) == 0 &&
        ActivePlatformFile.GetLowerLevel())
    {
        PakReadLowerLevel = ActivePlatformFile.GetLowerLevel();
    }

    FAssetRegistrySerializationOptions MergeOptions =
        MakeCookBridgeRegistryOptions();

    bool bAny = false;
    TSet<FString> LoadedRegistryCandidates;
    int32 ValidPakIndexes = 0;
    int32 RegistryCount = 0;

    for (const FString& PakPath : Selected)
    {
        TRefCountPtr<FPakFile> PakFile =
            new FPakFile(PakReadLowerLevel, *PakPath, false, true);
        if (!PakFile.IsValid() || !PakFile->IsValid())
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("COOK passive registry phase: invalid PAK index '%s'."),
                *PakPath);
            continue;
        }
        ++ValidPakIndexes;

        SquadCookedMount::FFindAssetRegistryVisitor Visitor;
        PakFile->PakVisitPrunedFilenames(Visitor);

        TArray<FString> Candidates;
        for (const FString& Match : Visitor.Matches)
        {
            SquadCookedMount::AddUniqueCandidate(Candidates, Match);
            if (FPaths::IsRelative(Match))
            {
                SquadCookedMount::AddUniqueCandidate(
                    Candidates,
                    FPaths::Combine(PakFile->GetMountPoint(), Match));
            }
        }

        const FString PakDir = FPaths::GetPath(PakPath);
        SquadCookedMount::AddUniqueCandidate(
            Candidates,
            FPaths::Combine(PakDir, TEXT("DevelopmentAssetRegistry.bin")));
        SquadCookedMount::AddUniqueCandidate(
            Candidates,
            FPaths::Combine(PakDir, TEXT("AssetRegistry.bin")));

        for (const FString& Candidate : Candidates)
        {
            const FString NormalizedCandidate =
                SquadCookedMount::NormalizeFilename(Candidate);
            if (LoadedRegistryCandidates.Contains(NormalizedCandidate))
            {
                continue;
            }

            TArray<uint8> Bytes;
            bool bRead = false;

            FPakEntry Entry;
            if (PakFile->Find(NormalizedCandidate, &Entry) == FPakFile::EFindResult::Found)
            {
                bRead = SquadCookedMount::ReadPakEntryBytesPassive(
                    *PakFile,
                    PakReadLowerLevel,
                    Entry,
                    Bytes);
            }

            // Preserve the old bridge's loose-file fallback. This is still a
            // passive physical/platform-file read and does not expose IoStore.
            if (!bRead && IFileManager::Get().FileExists(*NormalizedCandidate))
            {
                bRead = FFileHelper::LoadFileToArray(Bytes, *NormalizedCandidate);
            }

            if (!bRead)
            {
                continue;
            }

            FMemoryReader Reader(Bytes, true);
            FAssetRegistryState ModState;
            FAssetRegistryLoadOptions LoadOptions;
            FAssetRegistryVersion::Type Version =
                FAssetRegistryVersion::LatestVersion;

            if (!ModState.Load(Reader, LoadOptions, &Version))
            {
                continue;
            }

            if (!bAny)
            {
                OutCombinedState.InitializeFromExisting(
                    ModState,
                    MergeOptions,
                    FAssetRegistryState::EInitializationMode::Rebuild);
                bAny = true;
            }
            else
            {
                OutCombinedState.InitializeFromExisting(
                    ModState,
                    MergeOptions,
                    FAssetRegistryState::EInitializationMode::Append);
            }

            LoadedRegistryCandidates.Add(NormalizedCandidate);
            ++RegistryCount;

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK passive registry phase: read registry directly from PAK | pak='%s' | entry='%s' | assets=%d | packages=%d | version=%d"),
                *PakPath,
                *NormalizedCandidate,
                ModState.GetNumAssets(),
                ModState.GetNumPackages(),
                static_cast<int32>(Version));

            // One registry per logical primary pak is sufficient. Rootless
            // companion chunks normally contain no AssetRegistry entry.
            break;
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK passive registry phase: scan complete | PAKs=%d selected=%d validIndexes=%d registries=%d combinedPackages=%d | IoStoreMounted=NO"),
        AllPakFiles.Num(),
        Selected.Num(),
        ValidPakIndexes,
        RegistryCount,
        bAny ? OutCombinedState.GetNumPackages() : 0);

    return bAny;
}

bool FSquadCookedMountModule::PrepareSyntheticBasedOnRelease(
    const FAssetRegistryState& ExternalState)
{
    FString ReleaseVersion;
    if (!FParse::Value(
            FCommandLine::Get(),
            TEXT("BasedOnReleaseVersion="),
            ReleaseVersion) ||
        ReleaseVersion.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("COOK base bridge: no -BasedOnReleaseVersion was supplied; synthetic base registry skipped."));
        return false;
    }

    FString ExistingRootOverride;
    FParse::Value(
        FCommandLine::Get(),
        TEXT("BasedOnReleaseVersionRoot="),
        ExistingRootOverride);

    if (!ExistingRootOverride.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("COOK base bridge: command line already contains -BasedOnReleaseVersionRoot='%s'. Automatic synthetic-root replacement is skipped to avoid ambiguous duplicate command-line values."),
            *ExistingRootOverride);
        return false;
    }

    const FString SourceRoot =
        SquadCookedMount::NormalizeDirectory(
            FPaths::Combine(FPaths::ProjectDir(), TEXT("Releases")));
    const FString SourceReleaseDir =
        FPaths::Combine(SourceRoot, ReleaseVersion);

    TArray<FString> Platforms;
    FString TargetPlatformArg;
    if (FParse::Value(
            FCommandLine::Get(),
            TEXT("TargetPlatform="),
            TargetPlatformArg))
    {
        TargetPlatformArg.ParseIntoArray(Platforms, TEXT("+"), true);
    }

    if (Platforms.Num() == 0)
    {
        IFileManager::Get().FindFiles(
            Platforms,
            *FPaths::Combine(SourceReleaseDir, TEXT("*")),
            false,
            true);
    }

    const FString SyntheticRoot =
        SquadCookedMount::NormalizeDirectory(
            FPaths::Combine(
                FPaths::ProjectSavedDir(),
                TEXT("SquadCookedMount/CookBase")));

    FAssetRegistrySerializationOptions MergeOptions =
        MakeCookBridgeRegistryOptions();

    int32 SavedRegistries = 0;
    TSet<FString> UniquePlatforms;
    for (FString Platform : Platforms)
    {
        Platform.TrimStartAndEndInline();
        if (Platform.IsEmpty() || UniquePlatforms.Contains(Platform))
        {
            continue;
        }
        UniquePlatforms.Add(Platform);

        const TArray<FString> RelativeRegistryPaths = {
            FPaths::Combine(TEXT("Metadata"), GetDevelopmentAssetRegistryFilename()),
            TEXT("AssetRegistry.bin")
        };

        for (const FString& RelativeRegistryPath : RelativeRegistryPaths)
        {
            const FString SourceRegistry =
                FPaths::Combine(
                    SourceRoot,
                    ReleaseVersion,
                    Platform,
                    RelativeRegistryPath);

            if (!IFileManager::Get().FileExists(*SourceRegistry))
            {
                continue;
            }

            FAssetRegistryState BaseState;
            if (!LoadRegistryFileForCookBridge(SourceRegistry, BaseState))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("COOK base bridge: failed to load original release registry '%s'."),
                    *SourceRegistry);
                continue;
            }

            FAssetRegistryState MergedState;
            MergedState.InitializeFromExisting(
                BaseState,
                MergeOptions,
                FAssetRegistryState::EInitializationMode::Rebuild);
            MergedState.InitializeFromExisting(
                ExternalState,
                MergeOptions,
                FAssetRegistryState::EInitializationMode::Append);

            const bool bNativeCookAgainstFixedBase =
                SquadCookedMount::IsCookAgainstFixedBaseEffective();
            int32 SurrogatePackageCount = 0;
            if (!bNativeCookAgainstFixedBase)
            {
                SurrogatePackageCount =
                    MarkSyntheticRegistryAsFixedBaseSurrogate(MergedState);
            }

            const FString DestinationRegistry =
                FPaths::Combine(
                    SyntheticRoot,
                    ReleaseVersion,
                    Platform,
                    RelativeRegistryPath);

            if (!SaveRegistryFileForCookBridge(
                    DestinationRegistry,
                    MergedState))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Error,
                    TEXT("COOK base bridge: failed to save merged release registry '%s'."),
                    *DestinationRegistry);
                continue;
            }

            ++SavedRegistries;
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK base bridge: merged base registry | platform='%s' | basePackages=%d + externalPackages=%d -> mergedPackages=%d | fixedBaseSurrogatePackages=%d | '%s'"),
                *Platform,
                BaseState.GetNumPackages(),
                ExternalState.GetNumPackages(),
                MergedState.GetNumPackages(),
                SurrogatePackageCount,
                *DestinationRegistry);
        }
    }

    if (SavedRegistries == 0)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK base bridge: no source release registries found under '%s'. Synthetic based-on-release root was not enabled."),
            *SourceReleaseDir);
        return false;
    }

    if (!SquadCookedMount::IsCookAgainstFixedBaseEffective())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: native -CookAgainstFixedBase is absent. Temporary merged registries use PKG_CookGenerated only as a UE5.7 based-on-release source-verification surrogate; original Releases data is unchanged."));
    }

    const FString RootArg = FString::Printf(
        TEXT(" -BasedOnReleaseVersionRoot=\"%s\""),
        *SyntheticRoot);
    FCommandLine::Append(*RootArg);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK base bridge: appended synthetic -BasedOnReleaseVersionRoot='%s' | generated registries=%d"),
        *SyntheticRoot,
        SavedRegistries);

    bSyntheticBasedOnReleaseReady = true;
    return true;
}

void FSquadCookedMountModule::DiagnoseCookPackageStore(
    const FAssetRegistryState& ExternalState) const
{
    // UE 5.7 requires every FPackageStore::GetPackageStoreEntry call to run
    // inside FPackageStoreReadScope. PackageStore.cpp checks ThreadReadCount
    // before consulting any backend.
    FPackageStore& PackageStore = FPackageStore::Get();
    FPackageStoreReadScope PackageStoreReadScope(PackageStore);

    TMap<FPackageId, FName> KnownNamesById;
    auto AddPackageName = [&KnownNamesById](FName PackageName)
    {
        if (!PackageName.IsNone())
        {
            KnownNamesById.FindOrAdd(FPackageId::FromName(PackageName), PackageName);
        }
    };

    auto IsUnderCookedExternalRoot = [this](FName PackageName)
    {
        if (PackageName.IsNone())
        {
            return false;
        }

        const FString PackageText = PackageName.ToString();
        for (const FString& Root : MountedCookedLongRoots)
        {
            if (PackageText.StartsWith(Root, ESearchCase::IgnoreCase))
            {
                return true;
            }
        }
        return false;
    };

    // Keep the diagnostic bounded and generic: sample packages discovered from
    // the mounted cooked registries themselves instead of naming any mod/class.
    static constexpr int32 MaxTargetSamples = 32;
    TArray<FName> TargetSamples;
    TSet<FName> SeenTargets;

    ExternalState.EnumerateAllAssets(
        [this, &AddPackageName, &IsUnderCookedExternalRoot, &TargetSamples, &SeenTargets](const FAssetData& AssetData)
        {
            AddPackageName(AssetData.PackageName);
            const FPackageId PackageId = FPackageId::FromName(AssetData.PackageName);
            const bool bSelectedByZenClosure =
                CookSelectiveZenClosurePackageIds.IsEmpty() ||
                CookSelectiveZenClosurePackageIds.Contains(PackageId);

            if (TargetSamples.Num() < MaxTargetSamples &&
                IsUnderCookedExternalRoot(AssetData.PackageName) &&
                bSelectedByZenClosure &&
                !SeenTargets.Contains(AssetData.PackageName))
            {
                SeenTargets.Add(AssetData.PackageName);
                TargetSamples.Add(AssetData.PackageName);
            }
        });

    if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")))
    {
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

        AssetRegistryModule.Get().EnumerateAllAssets(
            [&AddPackageName](const FAssetData& AssetData)
            {
                AddPackageName(AssetData.PackageName);
                return true;
            });
    }

    TArray<FString> RootList;
    RootList.Reserve(MountedCookedLongRoots.Num());
    for (const FString& Root : MountedCookedLongRoots)
    {
        RootList.Add(Root);
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK PackageStore diagnostic | roots=%d [%s] | knownPackageIds=%d | sampledTargets=%d"),
        RootList.Num(),
        *FString::Join(RootList, TEXT(", ")),
        KnownNamesById.Num(),
        TargetSamples.Num());

    int32 TotalImports = 0;
    int32 TotalResolvedImports = 0;
    int32 TotalZenImports = 0;
    int32 TotalNonZenImports = 0;
    int32 TotalMissingImports = 0;
    int32 TotalUnresolvedNames = 0;
    int32 LoggedNonZen = 0;
    int32 LoggedMissing = 0;

    for (const FName TargetName : TargetSamples)
    {
        FPackageStoreEntry TargetEntry;
        const EPackageStoreEntryStatus TargetStatus =
            PackageStore.GetPackageStoreEntry(
                FPackageId::FromName(TargetName),
                TargetName,
                TargetEntry);

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK PackageStore sample | package='%s' | status=%s | loader=%s(%d) | imports=%d | shaderMaps=%d"),
            *TargetName.ToString(),
            PackageStoreStatusToString(TargetStatus),
            PackageLoaderToString(TargetEntry.LoaderType),
            static_cast<int32>(TargetEntry.LoaderType),
            TargetEntry.ImportedPackageIds.Num(),
            TargetEntry.ShaderMapHashes.Num());

        if (TargetStatus != EPackageStoreEntryStatus::Ok)
        {
            continue;
        }

        TotalImports += TargetEntry.ImportedPackageIds.Num();

        for (const FPackageId ImportedId : TargetEntry.ImportedPackageIds)
        {
            const FName* ImportedName = KnownNamesById.Find(ImportedId);
            if (!ImportedName)
            {
                ++TotalUnresolvedNames;
                continue;
            }

            ++TotalResolvedImports;

            FPackageStoreEntry ImportedEntry;
            const EPackageStoreEntryStatus ImportedStatus =
                PackageStore.GetPackageStoreEntry(
                    ImportedId,
                    *ImportedName,
                    ImportedEntry);

            if (ImportedStatus != EPackageStoreEntryStatus::Ok)
            {
                ++TotalMissingImports;
                if (LoggedMissing < 32)
                {
                    ++LoggedMissing;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("COOK PackageStore missing dependency | owner='%s' | import='%s' | id=0x%llX | status=%s"),
                        *TargetName.ToString(),
                        *ImportedName->ToString(),
                        ImportedId.Value(),
                        PackageStoreStatusToString(ImportedStatus));
                }
                continue;
            }

            if (ImportedEntry.LoaderType == EPackageLoader::Zen)
            {
                ++TotalZenImports;
            }
            else
            {
                ++TotalNonZenImports;
                if (LoggedNonZen < 32)
                {
                    ++LoggedNonZen;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("COOK PackageStore non-Zen dependency | owner='%s' | import='%s' | external=%s | selected=%s/%s(%d)"),
                        *TargetName.ToString(),
                        *ImportedName->ToString(),
                        IsUnderCookedExternalRoot(*ImportedName) ? TEXT("YES") : TEXT("NO"),
                        PackageStoreStatusToString(ImportedStatus),
                        PackageLoaderToString(ImportedEntry.LoaderType),
                        static_cast<int32>(ImportedEntry.LoaderType));
                }
            }
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK PackageStore diagnostic summary | sampledTargets=%d | imports=%d | resolvedNames=%d | unresolvedNames=%d | zen=%d | nonZen=%d | missing=%d"),
        TargetSamples.Num(),
        TotalImports,
        TotalResolvedImports,
        TotalUnresolvedNames,
        TotalZenImports,
        TotalNonZenImports,
        TotalMissingImports);
}
