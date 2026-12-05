--: Headers ---------------------------------------------
set_project ("payloader")
set_version ("0.1.0"  )
set_xmakever("2.8.0"  )


--: Includes --------------------------------------------
includes("./xmake/rules/*.lua")


--: Configs ---------------------------------------------
add_repositories("local-repo ./xmake/")
add_moduledirs("./xmake/modules/")

set_policy("build.c++.modules"                , true)
set_policy("build.c++.modules.std"            , true)
set_policy("build.c++.modules.gcc.cxx11abi"   , true)
set_policy("build.c++.modules.fallbackscanner", true)
set_policy("build.c++.modules.reuse.strict"   , true)


--: Values ----------------------------------------------
_embed_orig_set_values = _embed_orig_set_values or set_values
function set_values(...)
    local args = {...}
    if #args == 2 then
        local name, value = args[1], args[2]
        if type(value) == "table" and table.is_dictionary(value) then
            return _embed_orig_set_values(name, value, {expand = false})
        end
    end
    return _embed_orig_set_values(...)
end


--: Rules -----------------------------------------------
add_rules("vscode.compile_commands")


--: Deps ------------------------------------------------
add_requires("lbyte.stx v0.5.0", {configs = {use_modules = true}})


--: Targets ---------------------------------------------
target( "payload" )
    set_default  (false    )
    set_languages("c++23"  )
    set_kind     ("binary" )
    set_basename ("payload")

    add_rules("payload_extract")
    add_rules("cxx.scanner_norm")

    set_values("freestanding", true)
    set_values("entry", "payload")

    set_values("payload.cfg.payload", {
        mode      = "header",
        section   = ".payload",
        namespace = "payload",
        consteval = true,
    })

    add_files(
        "./src/payload.cpp",
        "./src/core/winstructs.cppm",
        "./src/core/utils.cppm"
    )

    add_includedirs("./src/include/")

    add_packages("lbyte.stx")

    on_config(function(target)
        import("actions").configure(target)
        target:add("cxflags", "-falign-loops=1", "-falign-functions=1")
    end)
    on_run   ( "actions.run_process" )


target( "loader" )
    set_default  (true     )
    set_languages("c++23"  )
    set_kind     ("binary" )
    set_basename ("loader" )

    add_files( "./src/loader.cpp" )
    add_includedirs("./src/include/")

    add_rules("cxx.scanner_norm")

    add_deps("payload")
    add_packages("lbyte.stx")

    on_config( "actions.configure"   )
    on_run   ( "actions.run_process" )

