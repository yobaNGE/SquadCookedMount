#include "BlueprintActions.h"
#include "SquadCookedMount.h"
#include "CookedMountLog.h"
#include "BlueprintActionDatabase.h"
#include "BlueprintActionFilter.h"
#include "BlueprintNodeSpawner.h"
#include "EdGraphSchema_K2.h"
#include "EdGraph/EdGraph.h"
#include "Engine/Blueprint.h"
#include "Engine/SimpleConstructionScript.h"
#include "Engine/SCS_Node.h"
#include "Components/ActorComponent.h"
#include "Engine/BlueprintGeneratedClass.h"
#include "HAL/IConsoleManager.h"
#include "UObject/Package.h"
#include "UObject/UObjectHash.h"
#include "UObject/UObjectIterator.h"
#include "UObject/UnrealType.h"

namespace SquadCookedMount
{
    static FString NormalizeDumpClassPath(FString InPath)
    {
        InPath.TrimStartAndEndInline();
        InPath.TrimQuotesInline();

        if (InPath.IsEmpty())
        {
            return InPath;
        }

        // Accept export-text paths such as:
        // /Script/Engine.BlueprintGeneratedClass'/ExternalCookedMod/...Foo.Foo_C'
        const FString ObjectPath = FPackageName::ExportTextPathToObjectPath(InPath);
        if (!ObjectPath.IsEmpty())
        {
            InPath = ObjectPath;
        }

        // Also accept a long package name and derive the generated-class object path.
        if (!InPath.Contains(TEXT(".")) && InPath.StartsWith(TEXT("/")))
        {
            const FString AssetName = FPackageName::GetLongPackageAssetName(InPath);
            if (!AssetName.IsEmpty())
            {
                InPath = FString::Printf(TEXT("%s.%s_C"), *InPath, *AssetName);
            }
        }

        return InPath;
    }

    static FString DescribeFunctionFlags(const UFunction* Function)
    {
        if (!Function)
        {
            return TEXT("<null>");
        }

        TArray<FString> Flags;

        const auto AddFlag = [&Flags, Function](EFunctionFlags Flag, const TCHAR* Name)
        {
            if (Function->HasAnyFunctionFlags(Flag))
            {
                Flags.Emplace(Name);
            }
        };

        AddFlag(FUNC_Public, TEXT("Public"));
        AddFlag(FUNC_Protected, TEXT("Protected"));
        AddFlag(FUNC_Private, TEXT("Private"));
        AddFlag(FUNC_Static, TEXT("Static"));
        AddFlag(FUNC_Const, TEXT("Const"));
        AddFlag(FUNC_Native, TEXT("Native"));
        AddFlag(FUNC_Event, TEXT("Event"));
        AddFlag(FUNC_BlueprintEvent, TEXT("BlueprintEvent"));
        AddFlag(FUNC_BlueprintCallable, TEXT("BlueprintCallable"));
        AddFlag(FUNC_BlueprintPure, TEXT("BlueprintPure"));
        AddFlag(FUNC_Exec, TEXT("Exec"));
        AddFlag(FUNC_Net, TEXT("Net"));
        AddFlag(FUNC_NetServer, TEXT("NetServer"));
        AddFlag(FUNC_NetClient, TEXT("NetClient"));
        AddFlag(FUNC_NetMulticast, TEXT("NetMulticast"));
        AddFlag(FUNC_NetReliable, TEXT("NetReliable"));

        return Flags.IsEmpty() ? TEXT("None") : FString::Join(Flags, TEXT("|"));
    }

    static FString DescribeParameterFlags(const FProperty* Property)
    {
        if (!Property)
        {
            return TEXT("<null>");
        }

        TArray<FString> Flags;
        if (Property->HasAnyPropertyFlags(CPF_ReturnParm)) Flags.Emplace(TEXT("Return"));
        if (Property->HasAnyPropertyFlags(CPF_OutParm)) Flags.Emplace(TEXT("Out"));
        if (Property->HasAnyPropertyFlags(CPF_ReferenceParm)) Flags.Emplace(TEXT("Ref"));
        if (Property->HasAnyPropertyFlags(CPF_ConstParm)) Flags.Emplace(TEXT("Const"));

        return Flags.IsEmpty() ? TEXT("In") : FString::Join(Flags, TEXT("|"));
    }

    static void DumpSingleFunction(const UClass* RequestedClass, const UFunction* Function)
    {
        if (!Function)
        {
            return;
        }

        const UClass* DeclaringClass = Cast<UClass>(Function->GetOuter());
        const bool bDeclaredHere = DeclaringClass == RequestedClass;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("  Function '%s' | declared=%s | owner='%s' | flags=0x%08X [%s] | parms=%d | returnOffset=%d"),
            *Function->GetName(),
            bDeclaredHere ? TEXT("HERE") : TEXT("INHERITED"),
            DeclaringClass ? *DeclaringClass->GetPathName() : TEXT("<unknown>"),
            static_cast<uint32>(Function->FunctionFlags),
            *DescribeFunctionFlags(Function),
            Function->NumParms,
            Function->ReturnValueOffset
        );

        const FString Category = Function->GetMetaData(FName(TEXT("Category")));
        const FString DisplayName = Function->GetMetaData(FName(TEXT("DisplayName")));
        const bool bInternalOnly = Function->HasMetaData(FName(TEXT("BlueprintInternalUseOnly")));
        const bool bBlueprintProtected = Function->HasMetaData(FName(TEXT("BlueprintProtected")));
        const bool bDeprecated = Function->HasMetaData(FName(TEXT("DeprecatedFunction")));

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("    metadata | Category='%s' | DisplayName='%s' | InternalOnly=%s | BlueprintProtected=%s | Deprecated=%s"),
            *Category,
            *DisplayName,
            bInternalOnly ? TEXT("YES") : TEXT("NO"),
            bBlueprintProtected ? TEXT("YES") : TEXT("NO"),
            bDeprecated ? TEXT("YES") : TEXT("NO")
        );

        int32 ParameterIndex = 0;
        for (TFieldIterator<FProperty> It(Function); It; ++It)
        {
            const FProperty* Property = *It;
            if (!Property || !Property->HasAnyPropertyFlags(CPF_Parm))
            {
                continue;
            }

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("    Param[%d] '%s' | type='%s' | flags=%s | propertyFlags=0x%016llX"),
                ParameterIndex++,
                *Property->GetName(),
                *Property->GetCPPType(),
                *DescribeParameterFlags(Property),
                static_cast<unsigned long long>(Property->GetPropertyFlags())
            );
        }
    }

    static UClass* ResolveDumpClass(const FString& RawPath, FString& OutResolvedPath)
    {
        OutResolvedPath = NormalizeDumpClassPath(RawPath);
        if (OutResolvedPath.IsEmpty())
        {
            return nullptr;
        }

        UClass* Class = FindObject<UClass>(nullptr, *OutResolvedPath);
        if (!Class)
        {
            Class = LoadObject<UClass>(nullptr, *OutResolvedPath);
        }

        // If the user supplied the Blueprint asset object path rather than _C,
        // retry as the generated class object path.
        if (!Class && OutResolvedPath.Contains(TEXT(".")) && !OutResolvedPath.EndsWith(TEXT("_C")))
        {
            FString PackagePart;
            FString ObjectPart;
            if (OutResolvedPath.Split(TEXT("."), &PackagePart, &ObjectPart, ESearchCase::CaseSensitive, ESearchDir::FromEnd))
            {
                const FString GeneratedClassPath =
                    FString::Printf(TEXT("%s.%s_C"), *PackagePart, *ObjectPart);

                Class = FindObject<UClass>(nullptr, *GeneratedClassPath);
                if (!Class)
                {
                    Class = LoadObject<UClass>(nullptr, *GeneratedClassPath);
                }

                if (Class)
                {
                    OutResolvedPath = GeneratedClassPath;
                }
            }
        }

        return Class;
    }

    static void HandleDumpClassCommand(const TArray<FString>& Args)
    {
        if (Args.IsEmpty())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Usage: SquadCookedMount.DumpClass <ClassPath> [Function Name Filter]")
            );
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Example: SquadCookedMount.DumpClass /ExternalCookedMod/Blueprints/BP_Example.BP_Example_C ExampleFunction")
            );
            return;
        }

        const FString RawClassPath = Args[0];

        FString FunctionFilter;
        if (Args.Num() > 1)
        {
            TArray<FString> FilterParts;
            for (int32 Index = 1; Index < Args.Num(); ++Index)
            {
                FilterParts.Add(Args[Index]);
            }
            FunctionFilter = FString::Join(FilterParts, TEXT(" "));
            FunctionFilter.TrimStartAndEndInline();
        }

        FString ResolvedPath;
        UClass* Class = ResolveDumpClass(RawClassPath, ResolvedPath);

        if (!Class)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("DumpClass: failed to resolve/load UClass | input='%s' | normalized='%s'"),
                *RawClassPath,
                *ResolvedPath
            );
            return;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("================ SquadCookedMount.DumpClass ================")
        );
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Class='%s' | input='%s' | super='%s' | flags=0x%08X | filter='%s'"),
            *Class->GetPathName(),
            *RawClassPath,
            Class->GetSuperClass() ? *Class->GetSuperClass()->GetPathName() : TEXT("<none>"),
            static_cast<uint32>(Class->GetClassFlags()),
            *FunctionFilter
        );

        TArray<UBlueprintGeneratedClass*> Hierarchy;
        UBlueprint::GetBlueprintHierarchyFromClass(Class, Hierarchy);
        for (UBlueprintGeneratedClass* Owner : Hierarchy)
        {
            USimpleConstructionScript* SCS = Owner->SimpleConstructionScript;
            UE_LOG(LogSquadCookedMount, Display, TEXT("SCS owner='%s' script='%s' roots=%d nodes=%d"),
                *Owner->GetPathName(), *GetPathNameSafe(SCS),
                SCS ? SCS->GetRootNodes().Num() : 0, SCS ? SCS->GetAllNodes().Num() : 0);
            if (!SCS)
            {
                continue;
            }
            for (const USCS_Node* Node : SCS->GetAllNodes())
            {
                if (!Node)
                {
                    UE_LOG(LogSquadCookedMount, Warning, TEXT("SCS null node in %s"), *Owner->GetPathName());
                    continue;
                }
                UE_LOG(LogSquadCookedMount, Display,
                    TEXT("SCS node='%s' variable='%s' guid=%s root=%d parent='%s' template='%s' componentClass='%s'"),
                    *Node->GetPathName(), *Node->GetVariableName().ToString(), *Node->VariableGuid.ToString(),
                    SCS->GetRootNodes().Contains(Node), *Node->ParentComponentOrVariableName.ToString(),
                    *GetPathNameSafe(Node->ComponentTemplate.Get()), *GetPathNameSafe(Node->ComponentClass.Get()));
                if (!Node->ComponentTemplate)
                {
                    const FString Expected = Node->GetVariableName().ToString() + USimpleConstructionScript::ComponentTemplateNameSuffix;
                    UE_LOG(LogSquadCookedMount, Warning, TEXT("SCS missing template '%s' exact candidate='%s'"),
                        *Expected, *GetPathNameSafe(FindObject<UActorComponent>(Owner, *Expected)));
                }
                for (const USCS_Node* Child : Node->GetChildNodes())
                {
                    UE_LOG(LogSquadCookedMount, Display, TEXT("SCS child='%s'"), *GetPathNameSafe(Child));
                }
            }
        }

        if (!FunctionFilter.IsEmpty())
        {
            UFunction* Exact = Class->FindFunctionByName(FName(*FunctionFilter));
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Exact FindFunctionByName('%s') = %s%s"),
                *FunctionFilter,
                Exact ? TEXT("FOUND: ") : TEXT("MISSING"),
                Exact ? *Exact->GetPathName() : TEXT("")
            );

            if (Exact)
            {
                DumpSingleFunction(Class, Exact);
            }
        }

        int32 TotalFunctions = 0;
        int32 DeclaredFunctions = 0;
        int32 MatchingFunctions = 0;

        for (TFieldIterator<UFunction> It(Class); It; ++It)
        {
            UFunction* Function = *It;
            if (!Function)
            {
                continue;
            }

            ++TotalFunctions;
            if (Function->GetOuter() == Class)
            {
                ++DeclaredFunctions;
            }

            if (!FunctionFilter.IsEmpty())
            {
                if (!Function->GetName().Contains(FunctionFilter, ESearchCase::IgnoreCase))
                {
                    continue;
                }

                // Exact result was already dumped above.
                if (Function->GetFName() == FName(*FunctionFilter))
                {
                    ++MatchingFunctions;
                    continue;
                }
            }

            ++MatchingFunctions;
            DumpSingleFunction(Class, Function);
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("DumpClass summary | total(include super)=%d | declaredHere=%d | displayedMatches=%d | exact='%s'"),
            TotalFunctions,
            DeclaredFunctions,
            MatchingFunctions,
            FunctionFilter.IsEmpty() ? TEXT("<not requested>") : *FunctionFilter
        );
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("============================================================")
        );
    }

    static FAutoConsoleCommand GDumpClassConsoleCommand(
        TEXT("SquadCookedMount.DumpClass"),
        TEXT("Dump a loaded/cooked UClass and reflected UFunctions. Usage: SquadCookedMount.DumpClass <ClassPath> [Function Name Filter]"),
        FConsoleCommandWithArgsDelegate::CreateStatic(&HandleDumpClassCommand)
    );

    // Cooked roots mounted by this plugin (for example "/ExternalCookedMod/").
    // The automatic Blueprint action watcher only scans classes under these roots,
    // so stock /Game and native /Script classes are never touched.
    static TSet<FString> GCookedBlueprintActionRoots;

    // Signature of the callable reflected functions last registered for a class.
    // This lets the watcher be cheap: unchanged classes are ignored.
    static TMap<TWeakObjectPtr<UClass>, uint32> GCookedBlueprintActionSignatures;

    void AddCookedBlueprintActionRoot(const FString& InRoot)
    {
        FString Root = InRoot;
        Root.TrimStartAndEndInline();

        if (Root.IsEmpty())
        {
            return;
        }

        if (!Root.StartsWith(TEXT("/")))
        {
            Root = TEXT("/") + Root;
        }
        if (!Root.EndsWith(TEXT("/")))
        {
            Root += TEXT("/");
        }

        GCookedBlueprintActionRoots.Add(Root);

        UE_LOG(
            LogSquadCookedMount,
            Verbose,
            TEXT("Blueprint action auto-refresh root registered: '%s'"),
            *Root);
    }

    static bool IsCookedBlueprintActionClass(const UClass* Class)
    {
        if (!Class ||
            !Cast<UBlueprintGeneratedClass>(Class) ||
            Class->HasAnyClassFlags(CLASS_NewerVersionExists | CLASS_Hidden))
        {
            return false;
        }

        const FString ClassPath = Class->GetPathName();

        for (const FString& Root : GCookedBlueprintActionRoots)
        {
            if (ClassPath.StartsWith(Root, ESearchCase::IgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    static uint32 ComputeCookedBlueprintActionSignature(UClass* Class)
    {
        uint32 Signature = 0x811C9DC5u;
        uint32 CallableCount = 0;

        if (!Class)
        {
            return 0;
        }

        for (TFieldIterator<UFunction> It(Class, EFieldIteratorFlags::ExcludeSuper); It; ++It)
        {
            UFunction* Function = *It;
            if (!Function)
            {
                continue;
            }

            const bool bCallable =
                Function->HasAnyFunctionFlags(FUNC_BlueprintCallable) &&
                FBlueprintActionDatabase::IsFunctionAllowed(
                    Function,
                    FBlueprintActionDatabase::EPermissionsContext::Node) &&
                UEdGraphSchema_K2::CanUserKismetCallFunction(Function);

            if (!bCallable)
            {
                continue;
            }

            ++CallableCount;
            Signature = HashCombineFast(Signature, GetTypeHash(Function->GetFName()));
            Signature = HashCombineFast(
                Signature,
                static_cast<uint32>(Function->FunctionFlags));
        }

        Signature = HashCombineFast(Signature, CallableCount);
        return Signature;
    }

    static TMap<UClass*, UBlueprint*> GCookedBlueprintActionProxies;

    static FString MakeCookedActionProxyName(const UClass* Class)
    {
        const uint32 PathHash = GetTypeHash(Class ? Class->GetPathName() : FString());
        FString BaseName = Class ? Class->GetName() : TEXT("UnknownClass");
        BaseName.ReplaceInline(TEXT("_C"), TEXT(""), ESearchCase::CaseSensitive);
        return FString::Printf(TEXT("BP_SquadCookedActionProxy_%s_%08X"), *BaseName, PathHash);
    }

    static UBlueprint* FindOrCreateCookedActionProxy(UClass* Class)
    {
        if (!Class)
        {
            return nullptr;
        }

        if (UBlueprint** Existing = GCookedBlueprintActionProxies.Find(Class))
        {
            if (IsValid(*Existing))
            {
                (*Existing)->GeneratedClass = Class;
                (*Existing)->SkeletonGeneratedClass = Class;
                return *Existing;
            }
        }

        const FString ProxyObjectName = MakeCookedActionProxyName(Class);
        const FString ProxyPackageName =
            FString::Printf(TEXT("/SquadCookedMount/TransientActions/%s"), *ProxyObjectName);

        UPackage* ProxyPackage = CreatePackage(*ProxyPackageName);
        if (!ProxyPackage)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("Cooked action proxy: failed to create package '%s'."),
                *ProxyPackageName
            );
            return nullptr;
        }

        UBlueprint* ProxyBlueprint =
            FindObject<UBlueprint>(ProxyPackage, *ProxyObjectName);

        if (!ProxyBlueprint)
        {
            ProxyBlueprint = NewObject<UBlueprint>(
                ProxyPackage,
                FName(*ProxyObjectName),
                RF_Public | RF_Standalone);
        }

        if (!ProxyBlueprint)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("Cooked action proxy: failed to create UBlueprint '%s'."),
                *ProxyObjectName
            );
            return nullptr;
        }

        // RefreshAssetActions() builds Blueprint member spawners from the
        // SkeletonGeneratedClass. A cooked BlueprintGeneratedClass normally
        // has no editor UBlueprint/SkeletonGeneratedClass owner, so give the
        // action database a lightweight editor-only proxy that points both
        // class slots at the real cooked UClass. The cooked UClass itself is
        // never modified.
        ProxyBlueprint->GeneratedClass = Class;
        ProxyBlueprint->SkeletonGeneratedClass = Class;
        ProxyBlueprint->BlueprintType = BPTYPE_Normal;
        ProxyBlueprint->AddToRoot();

        GCookedBlueprintActionProxies.Add(Class, ProxyBlueprint);
        return ProxyBlueprint;
    }

    static bool RegisterCookedClassActionsViaProxy(UClass* Class, const FString& FunctionFilter, UBlueprint* Context = nullptr)
    {
        if (!Class)
        {
            return false;
        }

        FBlueprintActionDatabase& ActionDatabase = FBlueprintActionDatabase::Get();
        ActionDatabase.GetAllActions();

        const bool bGeneratedClass = Cast<UBlueprintGeneratedClass>(Class) != nullptr;
        UBlueprint* RealGeneratingBlueprint = Cast<UBlueprint>(Class->ClassGeneratedBy);

        UE_LOG(
            LogSquadCookedMount,
            VeryVerbose,
            TEXT("Cooked action registration | class='%s' | BPGC=%s | ClassGeneratedBy='%s'"),
            *Class->GetPathName(),
            bGeneratedClass ? TEXT("YES") : TEXT("NO"),
            RealGeneratingBlueprint ? *RealGeneratingBlueprint->GetPathName() : TEXT("<null/non-UBlueprint>")
        );

        int32 DeclaredFunctions = 0;
        int32 BlueprintCallableFunctions = 0;
        int32 KismetCallableFunctions = 0;
        int32 FunctionAllowedCount = 0;

        for (TFieldIterator<UFunction> It(Class, EFieldIteratorFlags::ExcludeSuper); It; ++It)
        {
            UFunction* Function = *It;
            ++DeclaredFunctions;

            if (Function->HasAnyFunctionFlags(FUNC_BlueprintCallable))
            {
                ++BlueprintCallableFunctions;
            }

            const bool bFunctionAllowed =
                FBlueprintActionDatabase::IsFunctionAllowed(
                    Function,
                    FBlueprintActionDatabase::EPermissionsContext::Node);

            const bool bKismetCallable =
                UEdGraphSchema_K2::CanUserKismetCallFunction(Function);

            if (bFunctionAllowed)
            {
                ++FunctionAllowedCount;
            }
            if (bKismetCallable)
            {
                ++KismetCallableFunctions;
            }

            if (!FunctionFilter.IsEmpty() &&
                Function->GetName().Contains(FunctionFilter, ESearchCase::IgnoreCase))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("Cooked action function check | '%s' | flags=0x%08X | FunctionAllowed=%s | CanUserKismetCallFunction=%s | BlueprintCallable=%s"),
                    *Function->GetName(),
                    static_cast<uint32>(Function->FunctionFlags),
                    bFunctionAllowed ? TEXT("YES") : TEXT("NO"),
                    bKismetCallable ? TEXT("YES") : TEXT("NO"),
                    Function->HasAnyFunctionFlags(FUNC_BlueprintCallable) ? TEXT("YES") : TEXT("NO")
                );
            }
        }

        UBlueprint* ProxyBlueprint = FindOrCreateCookedActionProxy(Class);
        if (!ProxyBlueprint)
        {
            return false;
        }

        UE_LOG(
            LogSquadCookedMount,
            VeryVerbose,
            TEXT("Cooked action proxy | blueprint='%s' | IsAsset=%s | GeneratedClass='%s' | SkeletonGeneratedClass='%s'"),
            *ProxyBlueprint->GetPathName(),
            ProxyBlueprint->IsAsset() ? TEXT("YES") : TEXT("NO"),
            ProxyBlueprint->GeneratedClass ? *ProxyBlueprint->GeneratedClass->GetPathName() : TEXT("<null>"),
            ProxyBlueprint->SkeletonGeneratedClass ? *ProxyBlueprint->SkeletonGeneratedClass->GetPathName() : TEXT("<null>")
        );

        ActionDatabase.RefreshAssetActions(ProxyBlueprint);

        const FBlueprintActionDatabase::FActionRegistry& Registry =
            ActionDatabase.GetAllActions();
        const FBlueprintActionDatabase::FActionList* ProxyActions =
            Registry.Find(FObjectKey(ProxyBlueprint));
        const int32 RegisteredActions = ProxyActions ? ProxyActions->Num() : 0;

        UE_LOG(
            LogSquadCookedMount,
            VeryVerbose,
            TEXT("Cooked action proxy RESULT | class='%s' | declared=%d | BlueprintCallable=%d | FunctionAllowed=%d | CanUserKismetCallFunction=%d | registeredActions=%d"),
            *Class->GetPathName(),
            DeclaredFunctions,
            BlueprintCallableFunctions,
            FunctionAllowedCount,
            KismetCallableFunctions,
            RegisteredActions
        );

        if (ProxyActions && Context && Context->GeneratedClass)
        {
            int32 Members = 0;
            int32 InvalidOwners = 0;
            int32 Callable = 0;
            int32 Compatible = 0;
            int32 Unrelated = 0;
            FBlueprintActionFilter MemberFilter;
            FBlueprintActionFilter OtherFilter;
            MemberFilter.Context.Blueprints.Add(Context);
            if (UEdGraph* Graph = Context->GetLastEditedUberGraph())
            {
                MemberFilter.Context.Graphs.Add(Graph);
            }
            OtherFilter.Context = MemberFilter.Context;
            FBlueprintActionFilter::Add(MemberFilter.TargetClasses, Context->GeneratedClass);
            FBlueprintActionFilter::Add(OtherFilter.TargetClasses, UObject::StaticClass());
            for (const auto& Action : *ProxyActions)
            {
                FBlueprintActionInfo Info(ProxyBlueprint, Action.Get());
                if (const UFunction* Function = Info.GetAssociatedFunction())
                {
                    if (Function->GetOwnerClass() == Class)
                    {
                        ++Members;
                        if (!Function->HasAnyFunctionFlags(FUNC_Static) &&
                            Function->HasAnyFunctionFlags(FUNC_BlueprintCallable))
                        {
                            ++Callable;
                            FBlueprintActionInfo OtherInfo(ProxyBlueprint, Action.Get());
                            Compatible += !MemberFilter.IsFiltered(Info);
                            Unrelated += !OtherFilter.IsFiltered(OtherInfo);
                        }
                        if (Info.GetOwnerClass() != Class)
                        {
                            ++InvalidOwners;
                        }
                    }
                }
            }
            UE_LOG(LogSquadCookedMount, Display, TEXT("Action audit class='%s' members=%d invalidOwners=%d callable=%d compatible=%d unrelated=%d graphs=%d context='%s'"),
                *Class->GetPathName(), Members, InvalidOwners, Callable, Compatible, Unrelated,
                MemberFilter.Context.Graphs.Num(), *Context->GetPathName());
        }
        return RegisteredActions > 0;
    }

    static TSet<TWeakObjectPtr<UPackage>> PendingActionPackages;

    void QueueActionPackage(UPackage* Package, const FString& Name)
    {
        for (const FString& Root : GCookedBlueprintActionRoots)
        {
            if (Name.StartsWith(Root, ESearchCase::IgnoreCase))
            {
                PendingActionPackages.Add(Package);
                break;
            }
        }
    }

    static int32 RefreshChangedCookedBlueprintActions(bool bInitial)
    {
        if (GCookedBlueprintActionRoots.IsEmpty() || (!bInitial && PendingActionPackages.IsEmpty()))
        {
            return 0;
        }

        // Registration can load more packages. Leave those queued for the next tick.
        TSet<TWeakObjectPtr<UPackage>> Packages = MoveTemp(PendingActionPackages);
        FBlueprintActionDatabase::Get().GetAllActions();

        int32 ScannedClasses = 0;
        int32 UpdatedClasses = 0;

        auto RefreshClass = [&](UClass* Class)
        {
            if (!IsCookedBlueprintActionClass(Class))
            {
                return;
            }

            ++ScannedClasses;

            const uint32 Signature = ComputeCookedBlueprintActionSignature(Class);
            const TWeakObjectPtr<UClass> WeakClass(Class);
            const uint32* PreviousSignature =
                GCookedBlueprintActionSignatures.Find(WeakClass);

            if (PreviousSignature != nullptr &&
                *PreviousSignature == Signature)
            {
                return;
            }

            if (RegisterCookedClassActionsViaProxy(Class, FString()))
            {
                GCookedBlueprintActionSignatures.Add(WeakClass, Signature);
                ++UpdatedClasses;
            }
        };
        if (bInitial)
        {
            for (TObjectIterator<UClass> It; It; ++It)
            {
                RefreshClass(*It);
            }
        }
        else
        {
            TArray<UObject*> Objects;
            for (const TWeakObjectPtr<UPackage>& WeakPackage : Packages)
            {
                if (UPackage* Package = WeakPackage.Get())
                {
                    Objects.Reset();
                    GetObjectsWithPackage(Package, Objects, false);
                    for (UObject* Object : Objects)
                    {
                        if (UBlueprintGeneratedClass* Class = Cast<UBlueprintGeneratedClass>(Object))
                        {
                            RefreshClass(Class);
                        }
                    }
                }
            }
        }

        // Prune dead weak keys. Proxies normally keep registered cooked classes
        // alive, but this also handles classes that disappeared before registration.
        for (auto It = GCookedBlueprintActionSignatures.CreateIterator(); It; ++It)
        {
            if (!It.Key().IsValid())
            {
                It.RemoveCurrent();
            }
        }

        if (UpdatedClasses > 0)
        {
            UE_LOG(
                LogSquadCookedMount,
                Verbose,
                TEXT("Blueprint action auto-refresh | updated=%d | scannedCookedClasses=%d | roots=%d"),
                UpdatedClasses,
                ScannedClasses,
                GCookedBlueprintActionRoots.Num());
        }

        return UpdatedClasses;
    }

    void CleanupCookedActionProxies()
    {
        PendingActionPackages.Reset();

        if (FBlueprintActionDatabase* ActionDatabase = FBlueprintActionDatabase::TryGet())
        {
            for (const TPair<UClass*, UBlueprint*>& Pair : GCookedBlueprintActionProxies)
            {
                if (IsValid(Pair.Value))
                {
                    ActionDatabase->ClearAssetActions(Pair.Value);
                }
            }
        }

        for (const TPair<UClass*, UBlueprint*>& Pair : GCookedBlueprintActionProxies)
        {
            if (IsValid(Pair.Value) && Pair.Value->IsRooted())
            {
                Pair.Value->RemoveFromRoot();
            }
        }
        GCookedBlueprintActionProxies.Empty();
        GCookedBlueprintActionSignatures.Empty();
        GCookedBlueprintActionRoots.Empty();
    }

    static void HandleRefreshBlueprintActionsCommand(const TArray<FString>& Args)
    {
        if (Args.IsEmpty())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Usage: SquadCookedMount.RefreshBlueprintActions <ClassPath> [Function Name Filter]")
            );
            return;
        }

        FString ResolvedPath;
        UClass* Class = ResolveDumpClass(Args[0], ResolvedPath);

        if (!Class)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("RefreshBlueprintActions: failed to resolve/load UClass | input='%s' | normalized='%s'"),
                *Args[0],
                *ResolvedPath
            );
            return;
        }

        FString FunctionFilter;
        for (int32 Index = 1; Index < Args.Num(); ++Index)
        {
            if (!FunctionFilter.IsEmpty())
            {
                FunctionFilter += TEXT(" ");
            }
            FunctionFilter += Args[Index];
        }
        FunctionFilter.TrimStartAndEndInline();
        FunctionFilter.TrimQuotesInline();

        UBlueprint* Context = nullptr;
        if (FunctionFilter.RemoveFromStart(TEXT("Context=")))
        {
            Context = FindObject<UBlueprint>(nullptr, *FunctionFilter);
            if (!Context || !Context->GeneratedClass || !Context->GeneratedClass->IsChildOf(Class))
            {
                UE_LOG(LogSquadCookedMount, Warning, TEXT("Expected a loaded child Blueprint: '%s'"), *FunctionFilter);
                return;
            }
            FunctionFilter.Reset();
        }
        const bool bRegistered =
            RegisterCookedClassActionsViaProxy(Class, FunctionFilter, Context);

        if (bRegistered)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("RefreshBlueprintActions: member registration SUCCEEDED for '%s'. Re-open the Blueprint palette/context menu."),
                *Class->GetPathName()
            );
        }
        else
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("RefreshBlueprintActions: proxy registration FAILED for '%s'."),
                *Class->GetPathName()
            );
        }
    }

    static void HandleRefreshBlueprintActionsLoadedCommand(const TArray<FString>& Args)
    {
        FString RootFilter;
        if (!Args.IsEmpty())
        {
            RootFilter = Args[0];
            RootFilter.TrimStartAndEndInline();
            RootFilter.TrimQuotesInline();
        }

        FBlueprintActionDatabase& ActionDatabase =
            FBlueprintActionDatabase::Get();

        // Force normal DB initialization first, then refresh only classes that
        // already exist in memory. This intentionally does NOT load every
        // BlueprintGeneratedClass from cooked mods.
        ActionDatabase.GetAllActions();

        int32 ScannedClasses = 0;
        int32 RefreshedClasses = 0;

        for (TObjectIterator<UClass> It; It; ++It)
        {
            UClass* Class = *It;
            if (!Class ||
                Class->HasAnyClassFlags(CLASS_NewerVersionExists))
            {
                continue;
            }

            ++ScannedClasses;

            const FString ClassPath = Class->GetPathName();

            if (!RootFilter.IsEmpty() &&
                !ClassPath.StartsWith(RootFilter, ESearchCase::IgnoreCase))
            {
                continue;
            }

            // We care about late-loaded generated classes. Native /Script/
            // classes are already present during the normal database build.
            if (ClassPath.StartsWith(TEXT("/Script/"), ESearchCase::IgnoreCase))
            {
                continue;
            }

            if (RegisterCookedClassActionsViaProxy(Class, FString()))
            {
                ++RefreshedClasses;
            }
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("RefreshBlueprintActionsLoaded: refreshed=%d | scanned=%d | root='%s'"),
            RefreshedClasses,
            ScannedClasses,
            RootFilter.IsEmpty() ? TEXT("<all non-/Script/ loaded classes>") : *RootFilter
        );
    }

    static FAutoConsoleCommand GRefreshBlueprintActionsConsoleCommand(
        TEXT("SquadCookedMount.RefreshBlueprintActions"),
        TEXT("Rebuild Blueprint Action Database entries for one late-loaded cooked UClass."),
        FConsoleCommandWithArgsDelegate::CreateStatic(&HandleRefreshBlueprintActionsCommand)
    );

    static FAutoConsoleCommand GRefreshBlueprintActionsLoadedConsoleCommand(
        TEXT("SquadCookedMount.RefreshBlueprintActionsLoaded"),
        TEXT("Refresh Blueprint Action Database entries for already-loaded non-native classes. Optional arg: root prefix such as /ExternalCookedMod/."),
        FConsoleCommandWithArgsDelegate::CreateStatic(&HandleRefreshBlueprintActionsLoadedCommand)
    );
}

void FSquadCookedMountModule::StartBlueprintActionAutoRefresh()
{
#if WITH_EDITOR
    if (!bAutoRefreshBlueprintActions ||
        BlueprintActionAutoRefreshTickerHandle.IsValid())
    {
        return;
    }

    // From this point onward ShutdownModule may safely tear down the transient
    // action objects created by the editor-only refresh path. Cook commandlets
    // never enter this function, so they never touch the Blueprint action DB.
    bBlueprintActionSubsystemStarted = true;

    // Register classes that may already have loaded while the cooked containers
    // and AssetRegistry were being mounted.
    SquadCookedMount::RefreshChangedCookedBlueprintActions(true);

    BlueprintActionAutoRefreshTickerHandle =
        FTSTicker::GetCoreTicker().AddTicker(
            FTickerDelegate::CreateRaw(
                this,
                &FSquadCookedMountModule::TickBlueprintActionAutoRefresh),
            BlueprintActionAutoRefreshInterval);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Blueprint action auto-refresh ENABLED | interval=%.2fs"),
        BlueprintActionAutoRefreshInterval);
#endif
}

void FSquadCookedMountModule::StopBlueprintActionAutoRefresh()
{
#if WITH_EDITOR
    if (BlueprintActionAutoRefreshTickerHandle.IsValid())
    {
        FTSTicker::GetCoreTicker().RemoveTicker(
            BlueprintActionAutoRefreshTickerHandle);
        BlueprintActionAutoRefreshTickerHandle.Reset();
    }
#endif
}

bool FSquadCookedMountModule::TickBlueprintActionAutoRefresh(float /*DeltaTime*/)
{
#if WITH_EDITOR
    SquadCookedMount::RefreshChangedCookedBlueprintActions(false);
#endif
    return true;
}
