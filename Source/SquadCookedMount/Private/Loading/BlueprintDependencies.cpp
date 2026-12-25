#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

void FSquadCookedMountModule::IndexBlueprintReferencers()
{
    // Walk backward once. Never query the registry while servicing an async load request.
    IAssetRegistry& Registry = FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry")).Get();
    TSet<FName> Visited;
    TArray<FName> Pending;
    for (const auto& Pair : ExternalPackageNameToId)
    {
        if (ExternalPackageStockUFunctionSuperParents.Contains(Pair.Value) || NestedTemplateParents.Contains(Pair.Value))
        {
            Pending.Add(Pair.Key);
            Visited.Add(Pair.Key);
        }
    }

    // Cooked registries may omit dependency edges. The Zen package store retains them.
    TMultiMap<FName, FName> CookedReferencers;
    for (const auto& Pair : CookedDependencies)
    {
        const FName* Source = CookedPackageNames.Find(Pair.Key);
        if (!Source)
        {
            continue;
        }
        for (FPackageId Id : Pair.Value)
        {
            if (const FName* Target = CookedPackageNames.Find(Id))
            {
                CookedReferencers.Add(*Target, *Source);
            }
        }
    }
    CookedDependencies.Empty();
    CookedPackageNames.Empty();

    TArray<FName> Referencers;
    while (!Pending.IsEmpty())
    {
        const FName Dependency = Pending.Pop(EAllowShrinking::No);
        Referencers.Reset();
        Registry.GetReferencers(Dependency, Referencers, UE::AssetRegistry::EDependencyCategory::Package,
            UE::AssetRegistry::EDependencyQuery::Hard);
        for (auto It = CookedReferencers.CreateConstKeyIterator(Dependency); It; ++It)
        {
            Referencers.Add(It.Value());
        }
        for (FName Referencer : Referencers)
        {
            BlueprintDependencies.FindOrAdd(Referencer).AddUnique(Dependency);
            bool bSeen = false;
            Visited.Add(Referencer, &bSeen);
            if (!bSeen)
            {
                Pending.Add(Referencer);
            }
        }
    }
    UE_LOG(LogSquadCookedMount, Display, TEXT("Indexed %d Blueprint referencers"), BlueprintDependencies.Num());
}

void FSquadCookedMountModule::PrepareBlueprintDependencies(FName PackageName)
{
    if (!BlueprintDependencies.Contains(PackageName) && !ExternalPackageNameToId.Contains(PackageName))
    {
        return;
    }
    TMap<FName, FPackageId> Requested;
    TSet<FName> Visited;
    TArray<FName> Pending{PackageName};
    while (!Pending.IsEmpty())
    {
        const FName Current = Pending.Pop(EAllowShrinking::No);
        bool bSeen = false;
        Visited.Add(Current, &bSeen);
        if (bSeen)
        {
            continue;
        }
        if (const FPackageId* Id = ExternalPackageNameToId.Find(Current))
        {
            if ((ExternalPackageStockUFunctionSuperParents.Contains(*Id) && !PreparedBlueprintPackages.Contains(*Id)) ||
                NestedTemplateParents.Contains(*Id))
            {
                Requested.Add(Current, *Id);
            }
        }
        if (const TArray<FName>* Next = BlueprintDependencies.Find(Current))
        {
            Pending.Append(*Next);
        }
    }
    if (!Requested.IsEmpty())
    {
        UE_LOG(LogSquadCookedMount, Display, TEXT("On-demand request '%s' targets=%d"), *PackageName.ToString(), Requested.Num());
        PrepareRequestedBlueprints(Requested);
        for (const auto& Pair : Requested)
        {
            NestedTemplateParents.Remove(Pair.Value);
        }
    }
}
