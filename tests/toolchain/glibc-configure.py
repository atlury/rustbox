"""Accept the Rustbox generator banners without advertising GNU versions."""
from pathlib import Path
import sys
src,dest=map(Path,sys.argv[1:])
original=src.read_text()
for name,banner in [('AWK','awk (Rustbox) 0.1.0'),('BISON','bison (Rustbox LALR generator) 0.1.0')]:
    start=original.index('  ac_prog_version=\x60$'+name+' --version')
    end=original.index('  esac\n',start)+len('  esac\n')
    probe='''  ac_prog_version=$($%s --version 2>&1)
  case "$ac_prog_version" in
    "%s") ac_verc_fail=no ;;
    *) ac_verc_fail=yes ;;
  esac
''' % (name,banner)
    original=original[:start]+probe+original[end:]
dest.write_text(original)
