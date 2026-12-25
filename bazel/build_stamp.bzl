"""Isolates STABLE_GENTRAIL_BUILD from Bazel's stable-status.txt.

Extracting the single stamp key into a tiny file keeps host/user metadata from
stable-status.txt out of downstream action digests and prevents nightly build
IDs from invalidating external crate or toolchain caches.
"""

def _build_stamp_impl(ctx):
    out = ctx.actions.declare_file(ctx.attr.out)
    ctx.actions.run_shell(
        inputs = [ctx.info_file],
        outputs = [out],
        command = (
            "awk '$1 == \"STABLE_GENTRAIL_BUILD\" { sub(/^[^ ]* ?/, \"\"); print; found = 1; exit } " +
            "END { if (!found) printf \"\" }' \"$1\" > \"$2\""
        ),
        arguments = [ctx.info_file.path, out.path],
        mnemonic = "GentrailBuildStamp",
        progress_message = "Extracting GENTRAIL_BUILD stamp",
    )
    return [DefaultInfo(files = depset([out]))]

gentrail_build_stamp = rule(
    implementation = _build_stamp_impl,
    attrs = {
        "out": attr.string(default = "gentrail_build.txt"),
    },
)
