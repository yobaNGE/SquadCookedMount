#include "SquadCookedMount.h"
#include "CookedMountLog.h"
#include "Components/SceneComponent.h"
#include "Engine/Blueprint.h"
#include "Engine/BlueprintGeneratedClass.h"
#include "Engine/Engine.h"
#include "Engine/SCS_Node.h"
#include "Engine/SimpleConstructionScript.h"
#include "GameFramework/Actor.h"
#include "Kismet2/BlueprintEditorUtils.h"
#include "SubobjectDataSubsystem.h"

static USCS_Node* GetCreationNode(const FSubobjectData& Data)
{
    const auto* Context = Data.GetContextData().GetPtr<FSubobjectDataSubsystemContextData_SingleUObjectContextObject>();
    return Context ? Cast<USCS_Node>(Context->Object.Get()) : nullptr;
}

void FSquadCookedMountModule::SetComponentCreationListener(bool bEnable)
{
    if (bEnable == ComponentAddedHandle.IsValid() || IsRunningCommandlet() || !GEngine)
        return;

    if (USubobjectDataSubsystem* Subsystem = GEngine->GetEngineSubsystem<USubobjectDataSubsystem>())
    {
        auto& Added = Subsystem->OnNewSubobjectAdded();
        if (bEnable)
            ComponentAddedHandle = Added.AddRaw(this, &FSquadCookedMountModule::OnComponentAdded);
        else
        {
            Added.Remove(ComponentAddedHandle);
            ComponentAddedHandle.Reset();
        }
    }
}

void FSquadCookedMountModule::OnComponentAdded(const FSubobjectData& Data)
{
    // A stripped SCS node still has a handle. Only consider the new attachment.
    const FSubobjectData* Parent = Data.GetParentData();
    if (!Parent || Parent->GetComponentTemplate())
        return;

    USCS_Node* Missing = GetCreationNode(*Parent);
    if (!Missing || Missing->ComponentTemplate || !Missing->ComponentClass ||
        !ExternalPackageNameToId.Contains(Missing->GetOutermost()->GetFName()))
        return;

    USCS_Node* Node = GetCreationNode(Data);
    if (!Node || Node->bIsParentComponentNative || !Node->AttachToName.IsNone() ||
        Node->ParentComponentOrVariableName != Missing->GetVariableName())
        return;

    USimpleConstructionScript* SCS = Node->GetSCS();
    UBlueprint* BP = SCS ? SCS->GetBlueprint() : nullptr;
    UBlueprintGeneratedClass* Class = BP ? Cast<UBlueprintGeneratedClass>(BP->GeneratedClass) : nullptr;
    UClass* Owner = Missing->GetSCS() ? Missing->GetSCS()->GetOwnerClass() : nullptr;
    if (!Class || !Owner || BP->SimpleConstructionScript != SCS || !SCS->GetRootNodes().Contains(Node) ||
        !BP->ParentClass || !BP->ParentClass->IsChildOf(Owner) || Owner->GetFName() != Node->ParentComponentOwnerClassName ||
        BP->GetOutermost()->HasAnyPackageFlags(PKG_Cooked) || Missing->GetActualComponentTemplate(Class))
        return;

    const USceneComponent* Defaults = Cast<USceneComponent>(Missing->ComponentClass->GetDefaultObject(false));
    const USceneComponent* Child = Cast<USceneComponent>(Node->ComponentTemplate);
    if (!Defaults || !Defaults->IsEditorOnly() || !Child || Child->IsEditorOnly())
        return;

    // ExecuteScriptOnActor falls back to the actor root. Only use a proven native root.
    const AActor* Actor = Cast<AActor>(Class->GetDefaultObject(false));
    const USceneComponent* Root = Actor ? Actor->GetRootComponent() : nullptr;
    if (!Root || Root->CreationMethod != EComponentCreationMethod::Native || Root->IsEditorOnly() ||
        !Root->CanAttachAsChild(Child, NAME_None))
        return;

    Node->SetParent(Root);
    UE_LOG(LogSquadCookedMount, Display, TEXT("New component '%s' uses root '%s' instead of stripped editor-only '%s'"),
        *Node->GetPathName(), *Root->GetName(), *Missing->GetVariableName().ToString());
    FBlueprintEditorUtils::MarkBlueprintAsStructurallyModified(BP);
}
