import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--group', choices=('all', 'capacity', 'paths', 'reparse', 'depth', 'errors', 'concurrency'), default='all')
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    library = tests.parent / 'MonitorEvent' / 'sysmonuserlib'
    source = (args.source or library / 'ufile.cpp').resolve()
    output = args.output_dir or Path(tempfile.mkdtemp(prefix='hades-ufile-tests-'))
    output.mkdir(parents=True, exist_ok=True)
    (output / 'ufile_under_test.h').write_text('#include "' + source.as_posix() + '"\n', encoding='ascii')
    executable = output / 'ufile_boundary_tests.exe'
    subprocess.run([
        'cl', '/nologo', '/EHsc', '/std:c++14', '/W4', '/O2', '/DUNICODE', '/D_UNICODE',
        '/source-charset:.936', '/I' + str(output), '/I' + str(library),
        '/I' + str(tests.parent / 'HadesSdk' / 'include'),
        str(tests / 'ufile_boundary_tests.cpp'), '/Fe:' + str(executable),
        '/Fo:' + str(output / 'ufile_boundary_tests.obj'), '/link', 'Shlwapi.lib',
    ], check=True)
    subprocess.run([str(executable), args.group], check=True, timeout=30)
    print(f'User-mode test artifacts: {output}')


if __name__ == '__main__':
    main()
