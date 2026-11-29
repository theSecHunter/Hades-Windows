import argparse
from pathlib import Path
import re
import subprocess


def read_source(path):
    data = path.read_bytes()
    try:
        return data.decode('utf-8').replace('\r\n', '\n')
    except UnicodeDecodeError:
        return data.decode('cp936').replace('\r\n', '\n')


def extract_function(source, name):
    pattern = r'(?m)^(?:static ULONG|NTSTATUS|VOID|void) ' + re.escape(name)
    matches = re.findall(pattern + r'\([^;]*?\n\{.*?^\}', source, re.DOTALL)
    if len(matches) != 1:
        raise RuntimeError('Expected one function: ' + name)
    return matches[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-dir', type=Path)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--group', choices=('all', 'cleanup', 'path'), default='all')
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    driver = tests.parent
    source_dir = args.source_dir or driver
    output = args.output_dir or driver / 'Release/SafetyRegression/tests'
    output.mkdir(parents=True, exist_ok=True)
    devctrl = read_source(source_dir / 'devctrl.c')
    callouts = read_source(source_dir / 'callouts.c')
    fragments = [extract_function(devctrl, name) for name in (
        'devctrl_clean', 'devctrl_cancelRead', 'devctrl_serviceReads')]
    if 'static ULONG callout_copyProcessPath(' in callouts:
        fragments.append(extract_function(callouts, 'callout_copyProcessPath'))
        for name in ('helper_callout_classFn_TCPFflowEstablished',
                     'helper_callout_classFn_UDPflowEstablished',
                     'helper_callout_classFn_connectredirect'):
            callback = extract_function(callouts, name)
            if callback.count('callout_copyProcessPath(') != 1:
                raise RuntimeError('Missing bounded path copy in ' + name)
            if 'inMetaValues->processPath->' in callback:
                raise RuntimeError('Direct processPath access in ' + name)
    else:
        callback = extract_function(callouts, 'helper_callout_classFn_TCPFflowEstablished')
        assignment = re.search(
            r'flowContextLocal->processPathSize = inMetaValues->processPath->size;\s*'
            r'RtlCopyMemory\([^;]+;', callback)
        if assignment is None:
            raise RuntimeError('No baseline path copy found')
        body = assignment[0].replace('flowContextLocal->processPathSize', 'bytesCopied')
        body = body.replace('flowContextLocal->processPath', 'destination')
        body = body.replace('inMetaValues', 'metadata')
        fragments.append('static ULONG callout_copyProcessPath(WCHAR* destination, '
                         'ULONG destinationSize, const FWPS_INCOMING_METADATA_VALUES* metadata) '
                         '{ ULONG bytesCopied; (void)destinationSize; ' + body +
                         ' return bytesCopied; }')
    (output / 'netdrv_safety_source.h').write_text('\n'.join(fragments), encoding='utf-8')
    executable = output / 'netdrv_safety_tests.exe'
    subprocess.run([
        'cl', '/nologo', '/EHsc', '/std:c++14', '/W4', '/WX', '/Od', '/utf-8',
        '/I' + str(output), str(tests / 'netdrv_safety_tests.cpp'),
        '/Fe:' + str(executable), '/Fo:' + str(output / 'netdrv_safety_tests.obj'),
    ], check=True)
    subprocess.run([str(executable), args.group], check=True)


if __name__ == '__main__':
    main()
