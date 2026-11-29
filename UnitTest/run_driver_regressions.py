import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def read_source(path):
    data = path.read_bytes()
    try:
        return data.decode('utf-8-sig').replace('\r\n', '\n')
    except UnicodeDecodeError:
        return data.decode('gb18030').replace('\r\n', '\n')


def extract_function(path, name):
    pattern = r'(?m)^(?:NTSTATUS|VOID|void) ' + re.escape(name) + r'\([^{;]*\{.*?^\}'
    matches = re.findall(pattern, read_source(path), re.DOTALL)
    if len(matches) != 1:
        raise RuntimeError(f'Expected one complete function {name} in {path}')
    return matches[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-dir', type=Path)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--group', choices=('all', 'rules', 'image', 'thread'), default='all')
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    driver = tests.parent / 'MonitorEvent' / 'sysmondrv'
    source = args.source_dir or driver
    output = args.output_dir or Path(tempfile.mkdtemp(prefix='hades-driver-regressions-'))
    output.mkdir(parents=True, exist_ok=True)
    fragments = [read_source(driver / 'devctrl.h').split('DRIVER_DISPATCH')[0] + '\n#endif\n']
    event_codes = re.search(r'enum _NF_DATA_CODE\s*\{[^}]*\}NF_DATA_CODE;', read_source(driver / 'public.h'))
    if not event_codes:
        raise RuntimeError('Missing event protocol enum')
    fragments.append(event_codes[0])
    for filename, name in (
        ('rProcess.c', 'rProcess_SetIpsProcessName'),
        ('rRegister.c', 'rRegister_SetIpsProcessName'),
        ('rDirectory.c', 'rDirectory_SetIpsDirectRule'),
        ('rThread.c', 'rThrInject_SetIpsProcessName'),
        ('devctrl.c', 'devctrl_dispatch'),
        ('imagemod.c', 'Process_NotifyImage'),
        ('thread.c', 'Process_NotifyThread'),
    ):
        path = source / filename
        if not path.exists():
            path = driver / filename
        fragments.append(extract_function(path, name))
    (output / 'driver_regression_source.h').write_text('\n'.join(fragments), encoding='utf-8')
    executable = output / 'driver_rule_tests.exe'
    subprocess.run([
        'cl', '/nologo', '/EHsc', '/std:c++14', '/W4', '/O2', '/utf-8',
        '/wd4244', '/wd4267', '/DHADES_DRIVER_REGRESSIONS', '/I' + str(output),
        str(tests / 'driver_rule_tests.cpp'), '/Fe:' + str(executable),
        '/Fo:' + str(output / 'driver_rule_tests.obj'),
    ], check=True)
    subprocess.run([str(executable), args.group], check=True)
    print(f'User-mode test artifacts: {output}')


if __name__ == '__main__':
    main()
