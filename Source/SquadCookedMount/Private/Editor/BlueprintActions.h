#pragma once

#include "CoreMinimal.h"

namespace SquadCookedMount
{
    void AddCookedBlueprintActionRoot(const FString& InRoot);
    void QueueActionPackage(UPackage* Package, const FString& Name);
    void CleanupCookedActionProxies();
}
