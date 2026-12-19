"""Build a test-only clock or signal variant from the exact release libraries."""
from pathlib import Path
import os,subprocess,sys


def build(arch,mode,source,release,out,*,interrupt=False):
    target = arch+'-unknown-linux-musl'
    deps = release/target/'release/deps'
    dest = out/mode
    dest.mkdir(parents=True)
    def library(name):
        path, = deps.glob('lib'+name+'-*.rlib')
        return name+'='+str(path)
    env = os.environ.copy()
    if sys.platform=='darwin':
        env['DYLD_LIBRARY_PATH'] = subprocess.check_output(['rustc','--print','sysroot'],text=True).strip()+'/lib'
    def compile(*args):
        subprocess.run(['rustc','--edition=2024','--target',target,'-C','panic=abort','-C','opt-level=z',
                        '-C','force-unwind-tables=no','-L','dependency='+str(deps),'--extern',library('libc'),
                        *args],env=env,check=True)
    module,symbol = ('sleep_signal','main') if interrupt else ('clock_fault','clock_gettime')
    obj = dest/(module+'.o')
    compile('--crate-type=lib','--emit=obj',Path(__file__).with_name(module+'.rs'),'-o',obj)
    binary = dest/'rustbox-primitives'
    link = ['--crate-name','rustbox_primitives','-C','linker=rust-lld','-C','lto=fat',
            '-C','codegen-units=1','-C','strip=symbols','--extern',library('rustbox_generator_abi'),
            '--extern',library('rustbox_primitives'),'--extern',library('rustbox_sys'),
            'crates/rustbox-multicall-abi/src/bin/rustbox-primitives.rs','-C','link-arg=-lc','-o',binary]
    compile(*link)
    if binary.read_bytes()!=source.read_bytes():
        raise ValueError(('control relink differs from installed binary',arch,mode))
    compile(*link,'-C','link-arg='+str(obj),'-C','link-arg=--wrap='+symbol)
    if binary.read_bytes()==source.read_bytes():
        raise ValueError(('missing test wrapper',arch,mode))
