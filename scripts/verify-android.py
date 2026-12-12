#!/usr/bin/env python3
"""Check the final ntfy F-Droid APK, resolving all packaged backup XML variants."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET
import zipfile

STORAGE_DOMAINS = {'root', 'file', 'database', 'sharedpref', 'external',
                   'device_root', 'device_file', 'device_database', 'device_sharedpref'}


def backup_tree(dump):
    """Parse aapt2 element indentation and quoted backup-rule attributes."""
    stack = []
    root = None
    for line in dump.splitlines():
        element = re.match(r'^(\s*)E: ([\w-]+)\b', line)
        if element:
            indent, name = element.groups()
            while stack and stack[-1][0] >= len(indent):
                stack.pop()
            node = ET.Element(name)
            if stack:
                stack[-1][1].append(node)
            elif root is None:
                root = node
            else:
                raise ValueError('backup rules contain multiple root elements')
            stack.append((len(indent), node))
        else:
            attribute = re.match(r'^\s*A: ([\w-]+)="([^\"]*)"', line)
            if attribute and stack:
                stack[-1][1].set(*attribute.groups())
    return root


def verify_backup_rules(tool, path, manifest):
    reference = re.search(r'android:dataExtractionRules[^\n=]*=@(0x[\da-fA-F]+)\b', manifest)
    if not reference:
        raise ValueError('packaged manifest is missing dataExtractionRules reference')
    resources = subprocess.check_output([tool, 'dump', 'resources', str(path)], text=True)
    block = re.search(r'(?m)^\s*resource ' + re.escape(reference[1]) +
                      r' xml/data_extraction_rules\s*\n((?:(?!\s*resource\b)[^\n]*\n?)*)', resources)
    files = re.findall(r'\(file\) (\S+) type=XML', block[1]) if block else []
    if not files:
        raise ValueError('cannot resolve packaged backup rules resource')
    # Inspect every resource configuration, including aapt2 shortened filenames.
    for file in set(files):
        dump = subprocess.check_output([tool, 'dump', 'xmltree', '--file', file, str(path)], text=True)
        root = backup_tree(dump)
        if root is None or root.tag != 'data-extraction-rules':
            raise ValueError('invalid packaged backup rules root')
        if {child.tag for child in root} != {'cloud-backup', 'device-transfer'}:
            raise ValueError('unexpected backup transfer section')
        for section in ('cloud-backup', 'device-transfer'):
            nodes = root.findall(section)
            if len(nodes) != 1:
                raise ValueError(f'backup rules must contain one {section} section')
            exclusions = nodes[0].findall('exclude')
            if (len(exclusions) != len(STORAGE_DOMAINS)
                    or {e.get('domain') for e in exclusions} != STORAGE_DOMAINS
                    or any(e.get('path') != '.' for e in exclusions)
                    or any(child.tag != 'exclude' for child in nodes[0])):
                raise ValueError(f'{section}: backup exclusions must cover all nine storage domains')


def verify_server(tool, apk, policy_file=None, server_file=None):
    resources = subprocess.check_output([tool, 'dump', 'resources', str(apk)], text=True)
    if 'string/app_base_url' in resources or 'string/main_menu_docs_url' in resources:
        raise ValueError('Static server resources remain')
    with zipfile.ZipFile(apk) as archive:
        name = 'assets/ntfy-kv.json'
        if archive.namelist().count(name) != 1:
            raise ValueError('Expected one runtime policy')
        raw = archive.read(name)
        if policy_file and raw != policy_file.read_bytes():
            raise ValueError('Packaged policy mismatch')
        config = json.loads(raw)
        if (set(config) != {'url', 'verify', 'decrypt'} or not re.fullmatch(
                r'https://[a-z0-9.-]+/v/[a-zA-Z0-9_-]{43}[?]build_hash=[0-9a-f]{64}', config['url'])):
            raise ValueError('Invalid runtime configuration')
        if server_file:
            base = json.loads(subprocess.check_output(['python3', Path(__file__).with_name('android-policy.py')]))
            if {**config, 'url': config['url'].split('?')[0]} != base:
                raise ValueError('Unrecognized client keys or read capability')
    blocked = ('ntfy.sh', 'nopaste.net', 'github.com/binwiederhier', 'github.com/sponsors/binwiederhier',
               'play.google.com/store/apps/details?id=', 'market://details?id=')
    if server_file:
        blocked += (server_file.read_text().strip().removeprefix('https://').split(':')[0].lower(),)
    signatures = [address.encode(fmt) for address in blocked for fmt in ('ascii', 'utf-16le')]
    with zipfile.ZipFile(apk) as archive:
        for member in archive.infolist():
            data = archive.read(member).lower()
            if any(pattern in data for pattern in signatures):
                raise ValueError('Unexpected upstream address in ' + member.filename)


def verify(tool, apk):
    badging = subprocess.check_output([tool, 'dump', 'badging', str(apk)], text=True)
    if not re.search(r"^package: name='io\.heckel\.ntfy' ", badging, re.M):
        raise ValueError('unexpected Android package')
    if re.search(r'^application-debuggable', badging, re.M):
        raise ValueError('APK is debuggable')
    manifest = subprocess.check_output(
        [tool, 'dump', 'xmltree', '--file', 'AndroidManifest.xml', str(apk)], text=True)
    match = re.search(r'(?m)^(\s*)E: application\b[^\n]*\n', manifest)
    if not match:
        raise ValueError('missing application manifest element')
    attributes = []
    for line in manifest[match.end():].splitlines():
        if re.match(r'^\s*E:', line):
            break
        attributes.append(line)
    application = '\n'.join(attributes)
    for name in ('allowBackup', 'fullBackupContent'):
        if not re.search(r'android:' + name + r'[^\n=]*=\s*(?:false\b|\(type 0x12\)0x0\b)', application):
            raise ValueError(f'application must explicitly disable {name}')
    if 'com.google.firebase.provider.FirebaseInitProvider' in manifest:
        raise ValueError('F-Droid APK contains Firebase initialization provider')
    verify_backup_rules(tool, apk, application)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--aapt2', required=True)
    parser.add_argument('--server-file', type=Path)
    parser.add_argument('--policy', type=Path)
    parser.add_argument('apk', type=Path)
    args = parser.parse_args()
    if args.server_file or args.policy:
        verify_server(args.aapt2, args.apk, args.policy, args.server_file)
    verify(args.aapt2, args.apk)
    print('Android package, debugging and packaged backup rules verified')


if __name__ == '__main__':
    main()
