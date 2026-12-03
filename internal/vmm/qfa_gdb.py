# qfa module symbol loader for gdb.
#
# Like the kernel's lx-symbols, but maps *every* section the kernel reports
# in mod->sect_attrs (.init.text included), so breakpoints in module_init
# functions resolve to the right addresses. lx-symbols (as of 6.12) only maps
# .text/.data/.rodata/.bss/.text.hot/.text.unlikely.
#
# Sections are placed with objcopy into a private copy of the .ko, which is
# then loaded with offset 0. Passing per-section addresses to
# add-symbol-file is not enough: in a relocatable .ko, empty sections (e.g. a
# zero-size .text) share file offsets with real ones and gdb then resolves
# DWARF addresses against the wrong section (boom in .bss shows up at
# .init.text's address, and so on).
import os
import subprocess
import tempfile

import gdb

QFA_MODULE_DIRS = []
_loaded = {}
_tmpdir = tempfile.mkdtemp(prefix="qfa-gdb-")
_skip = {".symtab", ".strtab", ".shstrtab"}


def _find_ko(name):
    want = name.replace("-", "_") + ".ko"
    for d in QFA_MODULE_DIRS:
        for root, _dirs, files in os.walk(d):
            for f in files:
                if f.replace("-", "_") == want:
                    return os.path.join(root, f)
    return None


def _sections(mod):
    secs = {}
    try:
        sa = mod["sect_attrs"]
        if int(sa) == 0:
            return secs
        sa = sa.dereference()
        attrs = sa["attrs"]
        for n in range(int(sa["nsections"])):
            name = attrs[n]["battr"]["attr"]["name"].string()
            secs[name] = int(attrs[n]["address"])
    except gdb.error:
        pass
    return secs


def qfa_load_module(mod):
    name = mod["name"].string()
    ko = _find_ko(name)
    if ko is None:
        return
    secs = {k: v for k, v in _sections(mod).items() if v and k not in _skip}
    secs.setdefault(".text", int(mod["mem"][0]["base"]))  # MOD_TEXT
    placed = os.path.join(_tmpdir, "%s-0x%x.ko" % (name, secs[".text"]))
    cmd = ["objcopy", "--no-change-warnings"]
    for k, v in sorted(secs.items()):
        cmd += ["--change-section-address", "%s=0x%x" % (k, v)]
    subprocess.run(cmd + [ko, placed], check=True, capture_output=True)
    if name in _loaded:
        gdb.execute("remove-symbol-file %s" % _loaded[name], to_string=True)
    gdb.execute("add-symbol-file %s -o 0" % placed, to_string=True)
    _loaded[name] = placed
    gdb.write("qfa: loaded symbols for module %s (%d sections) from %s\n" % (name, len(secs), ko))


class _QfaModuleLoad(gdb.Breakpoint):
    """Loads symbols when a module is about to run its init function."""

    def stop(self):
        try:
            qfa_load_module(gdb.parse_and_eval("mod"))
        except Exception as e:  # never break the debug session
            gdb.write("qfa: module symbol load failed: %s\n" % e)
        return False


def qfa_setup(dirs):
    QFA_MODULE_DIRS[:] = dirs
    try:
        from linux import modules

        for m in modules.module_list():
            qfa_load_module(m)
    except Exception as e:
        gdb.write("qfa: could not scan loaded modules: %s\n" % e)
    _QfaModuleLoad("do_init_module", internal=True)
    gdb.write("qfa: watching module loads in %s\n" % ", ".join(dirs))
