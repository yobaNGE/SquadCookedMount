#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

DEFINE_LOG_CATEGORY(LogSquadCookedMount);
void FSquadCookedMountModule::StartupModule()
{
#if WITH_EDITOR
    PluginVersionName = TEXT("<descriptor-unavailable>");
    const TSharedPtr<IPlugin> SelfPlugin =
        IPluginManager::Get().FindPlugin(TEXT("SquadCookedMount"));
    if (SelfPlugin.IsValid())
    {
        const FString& DescriptorVersionName = SelfPlugin->GetDescriptor().VersionName;
        if (!DescriptorVersionName.IsEmpty())
        {
            PluginVersionName = DescriptorVersionName;
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SquadCookedMount %s starting."),
        *PluginVersionName);

    if (FParse::Param(FCommandLine::Get(), TEXT("UsePaks")))
    {
        UE_LOG(LogSquadCookedMount, Error, TEXT("-UsePaks is present. Remove it."));
        return;
    }

    FString RunCommandletName;
    FParse::Value(FCommandLine::Get(), TEXT("run="), RunCommandletName);
    bCookCommandletMode =
        IsRunningCommandlet() &&
        RunCommandletName.Equals(TEXT("Cook"), ESearchCase::IgnoreCase);

    // Blueprint action proxies/spawners are rooted UObjects. Module shutdown can
    // happen after CoreUObject has already torn down GUObjectArray, which makes
    // even constructing FObjectKey(UClass*) unsafe. Clean those editor-only
    // objects at OnEnginePreExit while CoreUObject is still alive.
    EnginePreExitHandle =
        FCoreDelegates::OnEnginePreExit.AddRaw(
            this,
            &FSquadCookedMountModule::HandleEnginePreExit);

    FString ConfigFilter;
    if (GConfig &&
        GConfig->GetString(
            TEXT("SquadCookedMount"),
            TEXT("PakNameFilter"),
            ConfigFilter,
            GEngineIni))
    {
        PakNameFilter = ConfigFilter;
    }

    if (GConfig)
    {
        GConfig->GetBool(
            TEXT("SquadCookedMount"),
            TEXT("AutoRefreshBlueprintActions"),
            bAutoRefreshBlueprintActions,
            GGameIni);

        GConfig->GetFloat(
            TEXT("SquadCookedMount"),
            TEXT("BlueprintActionRefreshInterval"),
            BlueprintActionAutoRefreshInterval,
            GGameIni);
    }

    BlueprintActionAutoRefreshInterval =
        FMath::Max(0.10f, BlueprintActionAutoRefreshInterval);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("PakNameFilter='%s' (empty = mount all PAKs)"),
        *PakNameFilter
    );

    IFileManager::Get().MakeDirectory(
        *FPaths::Combine(FPaths::ProjectDir(), SquadCookedMount::CookedModsFolderName),
        true);

    if (!IsRunningCommandlet())
    {
        FString EditorPakDir;
        if (!FParse::Value(FCommandLine::Get(), TEXT("SCMEditorPakDir="), EditorPakDir) || EditorPakDir.IsEmpty())
        {
            EditorPakDir = FPaths::Combine(FPaths::ProjectDir(), SquadCookedMount::CookedModsFolderName);
        }
        IFileManager::Get().FindFilesRecursive(
            EditorCookedPakPaths, *EditorPakDir,
            TEXT("*.pak"), true, false, false);

        bool bHasSelectedPak = false;
        for (const FString& PakPath : EditorCookedPakPaths)
        {
            if (PakNameFilter.IsEmpty() ||
                FPaths::GetCleanFilename(PakPath).Contains(PakNameFilter, ESearchCase::IgnoreCase))
            {
                bHasSelectedPak = true;
                break;
            }
        }
        if (!bHasSelectedPak)
        {
            UE_LOG(LogSquadCookedMount, Display, TEXT("No selected cooked PAKs; skipping editor mount initialization."));
            return;
        }
    }

    StartTargetedDiagnostics();

    LooseShaderDir =
        SquadCookedMount::NormalizeDirectory(
            FPaths::Combine(
                FPaths::ProjectSavedDir(),
                TEXT("SquadCookedMount/ShaderCache")));

    FString ConfiguredLooseShaderDir;
    if (GConfig && GConfig->GetString(
            TEXT("SquadCookedMount"),
            TEXT("LooseShaderDir"),
            ConfiguredLooseShaderDir,
            GGameIni) &&
        !ConfiguredLooseShaderDir.IsEmpty())
    {
        LooseShaderDir =
            SquadCookedMount::NormalizeDirectory(
                FPaths::ConvertRelativePathToFull(ConfiguredLooseShaderDir));
    }

    FString ConfiguredBaseGamePaksDir;
    if (GConfig && GConfig->GetString(
            TEXT("SquadCookedMount"),
            TEXT("BaseGamePaksDir"),
            ConfiguredBaseGamePaksDir,
            GGameIni) &&
        !ConfiguredBaseGamePaksDir.IsEmpty())
    {
        BaseGamePaksDir =
            SquadCookedMount::NormalizeDirectory(
                FPaths::ConvertRelativePathToFull(
                    ConfiguredBaseGamePaksDir));
    }

    IFileManager::Get().MakeDirectory(*LooseShaderDir, true);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("ShaderCacheDir='%s' | Configured BaseGamePaksDir='%s'"),
        *LooseShaderDir,
        *BaseGamePaksDir
    );


    if (bCookCommandletMode)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK commandlet mode: passive metadata only before AssetManager; external Zen plus the generic LinkerLoad public-export reindex bridge activate behind the AssetManager barrier on the first subsequent synchronous package load."));

        // v0.3.17m/n and the s-experimental three-package probe both proved
        // that exposing any retail-Zen ownership before SquadAssetManager
        // completion is unsafe.  v0.3.17u keeps retail /Game entirely
        // on the stock LinkerLoad path and defers all external-Zen mutation behind
        // the public UAssetManager completed-initial-scan barrier.
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
        IAssetRegistry& Registry = AssetRegistryModule.Get();

        if (Registry.IsLoadingAssets())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK base bridge: AssetRegistry still loading; preparing passive registry/IoStore metadata only. No retail Zen is exposed before AssetManager completion."));
        }
        else
        {
            bCookInitialAssetRegistryCallbackReached = true;
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK base bridge: AssetRegistry is already complete during PostEngineInit; preparing passive metadata only before the AssetManager completion barrier."));
        }

        const ECookRegistryPhaseResult StartupRegistryPhaseResult =
            PrepareCookCommandletRegistryPhase();
        if (StartupRegistryPhaseResult == ECookRegistryPhaseResult::Pending)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK base bridge: passive registry preparation is pending during PostEngineInit; retrying after the live AssetRegistry advances."));
        }
        else if (StartupRegistryPhaseResult == ECookRegistryPhaseResult::Failed)
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("COOK base bridge: passive registry preparation failed during PostEngineInit; OnCommandletPreMain will retry before the AssetManager barrier."));
        }

        CookCommandletPreMainHandle =
            FCoreDelegates::OnCommandletPreMain.AddRaw(
                this,
                &FSquadCookedMountModule::OnCookCommandletPreMain);

        CookCommandletPostMainHandle =
            FCoreDelegates::OnCommandletPostMain.AddRaw(
                this,
                &FSquadCookedMountModule::OnCookCommandletPostMain);

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: registered OnCommandletPreMain AssetManager barrier + OnCommandletPostMain fail-closed NullRHI material gate."));

        // Keep the AssetRegistry completion callback as diagnostics only. It
        // never mutates IoStore/FPackageStore and never arms activation; the
        // stronger AssetManager initial-scan barrier owns that transition.
        if (Registry.IsLoadingAssets())
        {
            AssetRegistryFilesLoadedHandle =
                Registry.OnFilesLoaded().AddRaw(
                    this,
                    &FSquadCookedMountModule::OnInitialAssetRegistryFilesLoaded);
        }

        return;
    }

    // v0.3.15a proved that exposing cooked packages before their shader
    // libraries are open is unsafe: startup loading can deserialize cooked
    // materials immediately, permanently leaving invalid ShaderMaps until a
    // package reload. Therefore the EARLY mount is allowed only after the
    // runtime ShaderCodeLibrary is already enabled and the shared SquadGame
    // loose library has been opened.
    bool bCanEarlyMountCookedPackages = false;

    if (FShaderCodeLibrary::IsEnabled())
    {
        // Normally these archives are cache hits. Rebuild from retail Squad
        // only when needed, then open the shared project library BEFORE any
        // cooked mod package becomes visible through FPackageStore.
        EnsureBaseShaderArchives();
        OpenLooseShaderLibrariesForRoot(TEXT("SquadGame"));

        bCanEarlyMountCookedPackages =
            OpenedShaderLibraries.Contains(TEXT("SquadGame"));

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("EARLY shader gate | ShaderCodeLibrary=ENABLED | SquadGame=%s | totalShaders=%u"),
            bCanEarlyMountCookedPackages ? TEXT("OPEN") : TEXT("MISSING"),
            FShaderCodeLibrary::GetShaderCount());
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("EARLY shader gate: ShaderCodeLibrary is not enabled yet; cooked packages will NOT be exposed early."));
    }

    if (bCanEarlyMountCookedPackages && PreparePakPlatformFileEarly())
    {
        MountAllCookedMods(/*bPostProcess=*/false);

        // Build the generic import index while container metadata is already
        // available, but do NOT mutate any vanilla LinkerLoad package here.
        // SquadAssetManager/initial AssetRegistry startup is sensitive to even
        // narrow changes in package-loader state. The first actual reindex is
        // deliberately delayed until the normal post-scan barrier below.
        BuildCrossLoaderImportIndex();
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("EARLY cooked package mount disabled for this run; using the stable delayed mount path. Startup hard references may remain unresolved, but cooked materials will not deserialize before shader libraries are ready."));
    }

    BeginDelayedMount();
#endif
}

void FSquadCookedMountModule::HandleEnginePreExit()
{
#if WITH_EDITOR
    if (bEnginePreExitCleanupDone)
    {
        return;
    }

    bEnginePreExitCleanupDone = true;
    SetComponentCreationListener(false);

    if (GEditor && BlueprintCompiledHandle.IsValid())
    {
        GEditor->OnBlueprintCompiled().Remove(BlueprintCompiledHandle);
        BlueprintCompiledHandle.Reset();
    }

    StopTargetedDiagnostics();

    if (bBlueprintActionSubsystemStarted)
    {
        StopBlueprintActionAutoRefresh();
        SquadCookedMount::CleanupCookedActionProxies();
        bBlueprintActionSubsystemStarted = false;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Pre-exit Blueprint cleanup complete while CoreUObject is still alive."));
    }
#endif
}

void FSquadCookedMountModule::ShutdownModule()
{
#if WITH_EDITOR
    SetComponentCreationListener(false);
    StopTargetedDiagnostics();

    if (EnginePreExitHandle.IsValid())
    {
        FCoreDelegates::OnEnginePreExit.Remove(EnginePreExitHandle);
        EnginePreExitHandle.Reset();
    }

    // Dynamic plugin unload can happen without an engine pre-exit broadcast. In
    // that case CoreUObject is still live and it is correct to clean the rooted
    // action objects here. During process shutdown HandleEnginePreExit() has
    // already done this work, so ShutdownModule never touches those UObjects.
    if (!bEnginePreExitCleanupDone && bBlueprintActionSubsystemStarted)
    {
        StopBlueprintActionAutoRefresh();
        SquadCookedMount::CleanupCookedActionProxies();
        bBlueprintActionSubsystemStarted = false;
    }

    if (CookCommandletPreMainHandle.IsValid())
    {
        FCoreDelegates::OnCommandletPreMain.Remove(CookCommandletPreMainHandle);
        CookCommandletPreMainHandle.Reset();
    }

    if (CookCommandletPostMainHandle.IsValid())
    {
        FCoreDelegates::OnCommandletPostMain.Remove(CookCommandletPostMainHandle);
        CookCommandletPostMainHandle.Reset();
    }

    if (CookSyncLoadPackageHandle.IsValid())
    {
        FCoreDelegates::OnSyncLoadPackage.Remove(CookSyncLoadPackageHandle);
        CookSyncLoadPackageHandle.Reset();
    }

    if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")) &&
        AssetRegistryFilesLoadedHandle.IsValid())
    {
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

        AssetRegistryModule.Get().OnFilesLoaded().Remove(AssetRegistryFilesLoadedHandle);
        AssetRegistryFilesLoadedHandle.Reset();
    }

    for (const FString& LibraryName : OpenedShaderLibraries)
    {
        FShaderCodeLibrary::CloseLibrary(LibraryName);
    }
    OpenedShaderLibraries.Reset();

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SquadCookedMount %s shutdown complete."),
        *PluginVersionName
    );

    // Do not delete PakPlatformFile and do not manually remove it from the
    // wrapper chain. It was created through FPlatformFileManager::GetPlatformFile.
    PakPlatformFile = nullptr;
    PreviousTopmostPlatformFile = nullptr;
#endif
}

void FSquadCookedMountModule::BeginDelayedMount()
{
    FAssetRegistryModule& AssetRegistryModule =
        FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

    IAssetRegistry& Registry = AssetRegistryModule.Get();

    if (!Registry.IsLoadingAssets())
    {
        OnInitialAssetRegistryFilesLoaded();
        return;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Waiting for initial AssetRegistry scan to finish before modifying the platform-file chain.")
    );

    AssetRegistryFilesLoadedHandle =
        Registry.OnFilesLoaded().AddRaw(
            this,
            &FSquadCookedMountModule::OnInitialAssetRegistryFilesLoaded);
}

void FSquadCookedMountModule::OnInitialAssetRegistryFilesLoaded()
{
    if (bCookCommandletMode)
    {
        TGuardValue<bool> AssetRegistryCallbackGuard(
            bCookInsideAssetRegistryFilesLoadedCallback,
            true);

        if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")) &&
            AssetRegistryFilesLoadedHandle.IsValid())
        {
            FAssetRegistryModule& AssetRegistryModule =
                FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
            AssetRegistryModule.Get().OnFilesLoaded().Remove(AssetRegistryFilesLoadedHandle);
            AssetRegistryFilesLoadedHandle.Reset();
        }

        bCookInitialAssetRegistryCallbackReached = true;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: initial AssetRegistry callback reached; no IoStore/PackageStore mutation inside this callback."));

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK base bridge: AssetRegistry callback finished plugin work untouched; waiting for AssetManager completed-initial-scan barrier before arming Zen activation."));
        return;
    }

    if (bMountStarted)
    {
        return;
    }

    bMountStarted = true;

    if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")) &&
        AssetRegistryFilesLoadedHandle.IsValid())
    {
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

        AssetRegistryModule.Get().OnFilesLoaded().Remove(AssetRegistryFilesLoadedHandle);
        AssetRegistryFilesLoadedHandle.Reset();
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Initial AssetRegistry scan finished. Promoting the already-prepared PakPlatformFile and running cooked post-processing.")
    );

    if (!PromotePakPlatformFile())
    {
        return;
    }

    // Containers should already be mounted from StartupModule. This second
    // pass deliberately skips re-mounting and performs the work that must wait
    // until the initial AssetRegistry scan is complete: cooked registry merge,
    // shader archive handling, primary assets, diagnostics, etc.
    MountAllCookedMods(/*bPostProcess=*/true);
    if (BuildCrossLoaderImportIndex())
    {
        // Build only the stock LinkerLoad public-export bridge that is safe to
        // establish after the initial AssetRegistry scan. External package-data
        // is not mutated here; UFunction ScriptImports are created JIT when an
        // external package is actually requested.
        RefreshLoadedLinkerPackagesForZenImports(
            nullptr,
            TEXT("EditorPostAssetRegistry"));
        IndexBlueprintReferencers();
        SetComponentCreationListener(true);

        if (GEditor && !BlueprintCompiledHandle.IsValid())
        {
            BlueprintCompiledHandle =
                GEditor->OnBlueprintCompiled().AddRaw(
                    this,
                    &FSquadCookedMountModule::RefreshLiveUFunctionScriptBindingsAfterBlueprintCompile);
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX JIT_UFUNCTION_BRIDGE_READY"));
    }
    StartBlueprintActionAutoRefresh();
}

IMPLEMENT_MODULE(FSquadCookedMountModule, SquadCookedMount)
