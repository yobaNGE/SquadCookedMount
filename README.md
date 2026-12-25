# SquadCookedMount 0.4.0-rc8

SquadCookedMount is an editor plugin for the **Squad SDK on Windows x64, Unreal Engine 5.7.4, CL 727552**. It mounts cooked mods, resolves Blueprint dependencies on demand, and exposes cooked Blueprint functions to the graph editor with context filtering.

## Build and load

The build command below assumes a local copy of SquadBuildKit alongside this repository in the SquadEditor directory. SquadBuildKit and the SDK are separate prerequisites. Run this command from the SquadEditor directory in PowerShell.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\SquadBuildKit\Build.ps1 -PluginPath (Resolve-Path .\SquadCookedMount\SquadCookedMount.uplugin).Path -Jobs 5
```

The build script prints the output directory. Check the build ID and DLL checksum against `build-result.json` next to the output plugin folder. To load the plugin for one session, add these arguments to the editor command line.

```text
-PLUGIN="<absolute path to the built SquadCookedMount.uplugin>" -EnablePlugins=SquadCookedMount
```

Load only one copy of the plugin. Close the editor before switching plugin versions or changing mounted containers.

## Mount a mod

Place the Windows client files (`.pak`, `.utoc` and `.ucas`) under `Squad/CookedMods`. The plugin searches subdirectories recursively. Keep all chunks of a mod together and keep server builds outside the search path.

To use an existing Steam Workshop installation directly, point the editor at the mod's Windows directory for that session.

```text
-SCMEditorPakDir="<SteamLibrary>\steamapps\workshop\content\393380\2432926361\Content\Paks\Windows"
```

Both editor loading phases use the same file list collected at startup. An empty selection skips loader and shader setup.

| File | Setting | Purpose |
| --- | --- | --- |
| Engine.ini | `PakNameFilter` | Select PAK filenames containing a substring. Filtering out required chunks can break dependencies. |
| Game.ini | `AutoRefreshBlueprintActions` | Enable automatic processing of Blueprint actions for newly loaded mod packages. |
| Game.ini | `BlueprintActionRefreshInterval` | Set the queue processing interval in seconds. |

Use the `[SquadCookedMount]` section for these settings.

## Blueprint behavior

The editor indexes hard references from the Asset Registry and imports from Zen packages. When the game thread requests a package, the plugin prepares its parent classes and nested templates. Opening a complex Blueprint for the first time can still block the editor while dependencies load. Early requests, background loads and references introduced after indexing may need additional handling. Cooking uses a separate loading path.

The plugin registers function actions through a Blueprint whose `SkeletonGeneratedClass` points to the cooked class. The graph editor can then check the owning class when filtering actions. After initial registration, `EndLoad` queues affected mod packages for refresh.

### Adding components to child Blueprints

Cooking can strip an editor-only component template while keeping its construction script node. Selecting that node as a parent can cause a new component to disappear from the Components tree after compilation.

When a scene component is added through `SubobjectDataSubsystem`, the plugin checks the new attachment. If the inherited parent belongs to a mounted mod, its class defaults to editor-only, and neither a template nor an override exists, the plugin uses the actor's native root when it can accept the child. This follows the runtime fallback for the missing parent.

The stripped node may still appear in the editor. Existing attachments, socket attachments, editor-only children and cases without a confirmed native root are left unchanged.

## Diagnostics

Run console commands after the plugin finishes initialization. `DumpClass` can trigger a synchronous load.

```text
SquadCookedMount.DumpClass <class-path> [function-filter]
SquadCookedMount.RefreshBlueprintActions <class-path> Context=<loaded-child-blueprint-path>
```

- `DumpClass` reports the Blueprint hierarchy, construction script nodes, parent links, GUIDs and component templates.
- `RefreshBlueprintActions` reports action owners and context filtering. Use the child Blueprint asset path without the generated class suffix `_C`. The `compatible` and `unrelated` counts compare the child class with UObject in the same graph.
- Launch with `-SCMInspectPackage=/Root/Path/BP_Name` to log export names, template references, filter flags and serialized sizes under `ZEN_EXPORT`.
- `PREARM_PARENT` measures synchronous parent loads including nested work. `UFUNCTION_PREARM_SUMMARY` separates parent load time from overall preparation time.
