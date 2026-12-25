"""Hermetic Bazel build-script replacement for libsqlite3-sys (bundled SQLite)."""

load("@rules_cc//cc:defs.bzl", "CcInfo", "cc_library")
load("@rules_rust//rust/private:providers.bzl", "BuildInfo")

def _sqlite3_build_info_impl(ctx):
    out_dir = ctx.actions.declare_directory(ctx.label.name + "_out_dir")
    ctx.actions.run_shell(
        inputs = [ctx.file.bindings],
        outputs = [out_dir],
        command = 'cp "$1" "$2/bindgen.rs"',
        arguments = [ctx.file.bindings.path, out_dir.path],
        mnemonic = "Sqlite3CopyBindings",
    )
    return [
        BuildInfo(
            compile_data = depset(),
            dep_env = None,
            flags = None,
            linker_flags = None,
            link_search_paths = None,
            out_dir = out_dir,
            rustc_env = None,
        ),
        ctx.attr.cc_lib[CcInfo],
    ]

_sqlite3_build_info = rule(
    implementation = _sqlite3_build_info_impl,
    attrs = {
        "bindings": attr.label(allow_single_file = True, mandatory = True),
        "cc_lib": attr.label(mandatory = True, providers = [CcInfo]),
    },
)

def libsqlite3_sys_bundled(name):
    cc_library(
        name = name + "_cc",
        srcs = ["sqlite3/sqlite3.c"],
        hdrs = [
            "sqlite3/sqlite3.h",
            "sqlite3/sqlite3ext.h",
        ],
        copts = [
            "-DSQLITE_CORE",
            "-DSQLITE_DEFAULT_FOREIGN_KEYS=1",
            "-DSQLITE_ENABLE_API_ARMOR",
            "-DSQLITE_ENABLE_COLUMN_METADATA",
            "-DSQLITE_ENABLE_DBSTAT_VTAB",
            "-DSQLITE_ENABLE_FTS3",
            "-DSQLITE_ENABLE_FTS3_PARENTHESIS",
            "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_JSON1",
            "-DSQLITE_ENABLE_LOAD_EXTENSION=1",
            "-DSQLITE_ENABLE_RTREE",
            "-DSQLITE_ENABLE_STAT4",
            "-DSQLITE_SOUNDEX",
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_USE_URI",
        ] + select({
            "@platforms//os:windows": [],
            "//conditions:default": [
                "-Wno-unused-but-set-variable",
                "-Wno-unused-function",
                "-Wno-unused-variable",
            ],
        }),
        linkopts = select({
            "@platforms//os:linux": [
                "-ldl",
                "-lm",
                "-lpthread",
            ],
            "//conditions:default": [],
        }),
    )

    _sqlite3_build_info(
        name = name,
        bindings = "sqlite3/bindgen_bundled_version.rs",
        cc_lib = ":" + name + "_cc",
        visibility = ["//visibility:public"],
    )
